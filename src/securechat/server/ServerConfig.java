package securechat.server;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

/** Server settings loaded from a .properties file, with safe defaults. */
public class ServerConfig {

    private final int port;
    private final int maxClients;
    private final int authTimeoutSeconds;

    private final Path keystorePath;
    private final String keystorePassword;

    private final Path usersFile;
    private final int pbkdf2Iterations;
    private final int maxLoginAttempts;
    private final int lockoutSeconds;

    private final int maxMessagesPerSecond;
    private final int maxRateViolations;
    private final int maxMessageLength;
    private final int maxConnectionsPerIp;

    private final Path securityLogFile;

    private ServerConfig(Properties p) {
        this.port = intValue(p, "port", 9090, 1, 65535);
        this.maxClients = intValue(p, "max_clients", 50, 1, 10_000);
        this.authTimeoutSeconds = intValue(p, "auth_timeout_seconds", 180, 1, 3600);

        this.keystorePath = Path.of(p.getProperty("keystore_path", "certs/server-keystore.p12").trim());
        // An environment variable keeps the real password out of the config file.
        String envPassword = System.getenv("CHAT_KEYSTORE_PASSWORD");
        this.keystorePassword = envPassword != null ? envPassword : p.getProperty("keystore_password", "").trim();

        this.usersFile = Path.of(p.getProperty("users_file", "data/users.txt").trim());
        this.pbkdf2Iterations = intValue(p, "pbkdf2_iterations", 600_000, 10_000, 10_000_000);
        this.maxLoginAttempts = intValue(p, "max_login_attempts", 5, 1, 100);
        this.lockoutSeconds = intValue(p, "lockout_seconds", 300, 1, 86_400);

        this.maxMessagesPerSecond = intValue(p, "max_messages_per_second", 5, 1, 1000);
        this.maxRateViolations = intValue(p, "max_rate_violations", 20, 1, 10_000);
        this.maxMessageLength = intValue(p, "max_message_length", 500, 1, 10_000);
        this.maxConnectionsPerIp = intValue(p, "max_connections_per_ip", 5, 1, 10_000);

        this.securityLogFile = Path.of(p.getProperty("security_log_file", "logs/security.log").trim());
    }

    public static ServerConfig load(Path file) throws IOException {
        Properties p = new Properties();
        if (Files.exists(file)) {
            try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                p.load(reader);
            }
        } else {
            System.out.println("Config file not found (" + file + "), using defaults.");
        }
        return new ServerConfig(p);
    }

    private static int intValue(Properties p, String key, int defaultValue, int min, int max) {
        String raw = p.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        int value;
        try {
            value = Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Config '" + key + "' must be a number, got: " + raw);
        }
        if (value < min || value > max) {
            throw new IllegalArgumentException(
                    "Config '" + key + "' must be between " + min + " and " + max + ", got: " + value);
        }
        return value;
    }

    public int port() {
        return port;
    }

    public int maxClients() {
        return maxClients;
    }

    public int authTimeoutSeconds() {
        return authTimeoutSeconds;
    }

    public Path keystorePath() {
        return keystorePath;
    }

    public String keystorePassword() {
        return keystorePassword;
    }

    public Path usersFile() {
        return usersFile;
    }

    public int pbkdf2Iterations() {
        return pbkdf2Iterations;
    }

    public int maxLoginAttempts() {
        return maxLoginAttempts;
    }

    public int lockoutSeconds() {
        return lockoutSeconds;
    }

    public int maxMessagesPerSecond() {
        return maxMessagesPerSecond;
    }

    public int maxRateViolations() {
        return maxRateViolations;
    }

    public int maxMessageLength() {
        return maxMessageLength;
    }

    public int maxConnectionsPerIp() {
        return maxConnectionsPerIp;
    }

    public Path securityLogFile() {
        return securityLogFile;
    }
}
