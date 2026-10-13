package securechat.server;

import securechat.common.Protocol;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Registration, login and temporary account lockout.
 * Passwords are never stored: each user has a random salt and a PBKDF2 hash.
 * File format, one user per line:  username:iterations:salt(Base64):hash(Base64)
 */
public class AuthManager {

    public enum Status { SUCCESS, INVALID_CREDENTIALS, JUST_LOCKED, LOCKED }

    public enum RegisterResult { SUCCESS, INVALID_USERNAME, WEAK_PASSWORD, USERNAME_TAKEN }

    /** username is the stored spelling on SUCCESS; lockSecondsLeft is set for the two locked states. */
    public record LoginResult(Status status, String username, long lockSecondsLeft) {
    }

    public static final int MIN_PASSWORD_LENGTH = 8;
    public static final int MAX_PASSWORD_LENGTH = 128;

    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int SALT_BYTES = 16;
    private static final int HASH_BITS = 256;

    private record User(String name, int iterations, byte[] salt, byte[] hash) {
    }

    private static final class Failures {
        int count;
        long lockedUntil;
    }

    private final Path file;
    private final int iterations;
    private final int maxAttempts;
    private final long lockoutMillis;

    private final SecureRandom random = new SecureRandom();
    private final byte[] dummySalt = new byte[SALT_BYTES];
    private final Map<String, User> users = new ConcurrentHashMap<>();
    // Guarded by "this".
    private final Map<String, Failures> failures = new HashMap<>();

    public AuthManager(Path file, int iterations, int maxAttempts, int lockoutSeconds) throws IOException {
        this.file = file;
        this.iterations = iterations;
        this.maxAttempts = maxAttempts;
        this.lockoutMillis = lockoutSeconds * 1000L;
        random.nextBytes(dummySalt);
        load();
    }

    public synchronized RegisterResult register(String username, String password) throws IOException {
        if (!Protocol.isValidUsername(username)) {
            return RegisterResult.INVALID_USERNAME;
        }
        if (password.length() < MIN_PASSWORD_LENGTH || password.length() > MAX_PASSWORD_LENGTH) {
            return RegisterResult.WEAK_PASSWORD;
        }
        if (users.containsKey(key(username))) {
            return RegisterResult.USERNAME_TAKEN;
        }
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        users.put(key(username), new User(username, iterations, salt, hash(password, salt, iterations)));
        try {
            save();
        } catch (IOException e) {
            users.remove(key(username));
            throw e;
        }
        return RegisterResult.SUCCESS;
    }

    public LoginResult login(String username, String password) {
        User user = users.get(key(username));
        boolean usablePassword = !password.isEmpty() && password.length() <= MAX_PASSWORD_LENGTH;
        if (user == null) {
            // Spend the same time as a real check, so response time does not reveal which names exist.
            if (usablePassword) {
                hash(password, dummySalt, iterations);
            }
            return new LoginResult(Status.INVALID_CREDENTIALS, null, 0);
        }
        long locked = lockSecondsLeft(key(username));
        if (locked > 0) {
            return new LoginResult(Status.LOCKED, user.name(), locked);
        }
        // MessageDigest.isEqual compares in constant time, unlike Arrays.equals.
        boolean correct = usablePassword
                && MessageDigest.isEqual(hash(password, user.salt(), user.iterations()), user.hash());
        if (correct) {
            clearFailures(key(username));
            return new LoginResult(Status.SUCCESS, user.name(), 0);
        }
        return recordFailure(user);
    }

    private synchronized long lockSecondsLeft(String key) {
        Failures f = failures.get(key);
        if (f == null || f.lockedUntil == 0) {
            return 0;
        }
        long left = f.lockedUntil - System.currentTimeMillis();
        if (left <= 0) {
            failures.remove(key);
            return 0;
        }
        return (left + 999) / 1000;
    }

    private synchronized LoginResult recordFailure(User user) {
        Failures f = failures.computeIfAbsent(key(user.name()), k -> new Failures());
        f.count++;
        if (f.count < maxAttempts) {
            return new LoginResult(Status.INVALID_CREDENTIALS, user.name(), 0);
        }
        f.count = 0;
        f.lockedUntil = System.currentTimeMillis() + lockoutMillis;
        return new LoginResult(Status.JUST_LOCKED, user.name(), lockoutMillis / 1000);
    }

    private synchronized void clearFailures(String key) {
        failures.remove(key);
    }

    private static byte[] hash(String password, byte[] salt, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, HASH_BITS);
        try {
            return SecretKeyFactory.getInstance(ALGORITHM).generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2 is not available", e);
        } finally {
            spec.clearPassword();
        }
    }

    private void load() throws IOException {
        if (!Files.exists(file)) {
            return;
        }
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i).trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] parts = line.split(":");
            try {
                if (parts.length != 4) {
                    throw new IllegalArgumentException("expected 4 fields");
                }
                Base64.Decoder base64 = Base64.getDecoder();
                users.put(key(parts[0]), new User(parts[0], Integer.parseInt(parts[1]),
                        base64.decode(parts[2]), base64.decode(parts[3])));
            } catch (IllegalArgumentException e) {
                throw new IOException("Corrupt users file " + file + " at line " + (i + 1) + ": " + e.getMessage());
            }
        }
    }

    // Write a temp file, then swap it in, so a crash mid-write cannot destroy the user list.
    private void save() throws IOException {
        if (file.getParent() != null) {
            Files.createDirectories(file.getParent());
        }
        Path temp = file.resolveSibling(file.getFileName() + ".tmp");
        Base64.Encoder base64 = Base64.getEncoder();
        try (BufferedWriter writer = Files.newBufferedWriter(temp, StandardCharsets.UTF_8)) {
            writer.write("# username:iterations:salt:hash  (PBKDF2-HMAC-SHA256, Base64)");
            writer.newLine();
            for (User user : users.values()) {
                writer.write(user.name() + ":" + user.iterations() + ":"
                        + base64.encodeToString(user.salt()) + ":" + base64.encodeToString(user.hash()));
                writer.newLine();
            }
        }
        try {
            Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static String key(String username) {
        return username.toLowerCase(Locale.ROOT);
    }
}
