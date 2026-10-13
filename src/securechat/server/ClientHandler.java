package securechat.server;

import securechat.common.Message;
import securechat.common.Protocol;

import javax.net.ssl.SSLException;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

/** Serves one connected client for the lifetime of its socket: authenticate first, then chat. */
public class ClientHandler implements Runnable {

    // Enough for "LOGIN|" + username + "|" + the longest allowed password.
    private static final int MAX_AUTH_LINE = 256;
    private static final long VIOLATION_WINDOW_MILLIS = 10_000;

    private final Socket socket;
    private final Server server;
    private final ServerConfig config;
    private final SecurityLogger securityLog;
    private final String ip;
    private final RateLimiter rateLimiter;

    private BufferedWriter out;
    private volatile String username;
    private boolean quitRequested;
    private boolean kicked;
    private int violations;
    private long violationWindowStart;

    public ClientHandler(Socket socket, Server server) {
        this.socket = socket;
        this.server = server;
        this.config = server.config();
        this.securityLog = server.securityLog();
        this.ip = socket.getInetAddress().getHostAddress();
        this.rateLimiter = new RateLimiter(config.maxMessagesPerSecond());
    }

    @Override
    public void run() {
        try {
            // Covers the TLS handshake and the login, so idle sockets cannot hold a worker forever.
            socket.setSoTimeout(config.authTimeoutSeconds() * 1000);
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            out = new BufferedWriter(
                    new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8));

            if (!authenticate(in)) {
                return;
            }
            socket.setSoTimeout(0);
            server.broadcast(Protocol.SYSTEM, Protocol.SERVER_NAME, username + " joined the chat");

            // Room for an over-long message we can answer politely; beyond that we disconnect.
            int maxLine = config.maxMessageLength() * 4 + 256;
            String line;
            while (!quitRequested && !kicked && (line = Protocol.readLine(in, maxLine)) != null) {
                handle(line);
            }
        } catch (Protocol.LineTooLongException e) {
            kicked = true;
            securityLog.log(SecurityEvent.KICKED, ip, username, "oversized line");
            sendError("Disconnected: message far too long");
        } catch (SocketTimeoutException e) {
            securityLog.log(SecurityEvent.AUTH_TIMEOUT, ip, null, "no login within " + config.authTimeoutSeconds() + "s");
        } catch (SSLException e) {
            if (username == null && server.isRunning()) {
                securityLog.log(SecurityEvent.TLS_HANDSHAKE_FAILED, ip, null, e.getMessage());
            }
        } catch (IOException e) {
            // Connection reset, cable pulled, client killed, or closed by shutdown.
        } catch (RuntimeException e) {
            // A bug in one handler must never take the server down with it.
            Server.log("Unexpected error for " + ip + ": " + e);
        } finally {
            cleanup();
        }
    }

    /** Loops until a successful REGISTER or LOGIN, or until the attempts run out. */
    private boolean authenticate(BufferedReader in) throws IOException {
        for (int failed = 0; failed < config.maxLoginAttempts(); failed++) {
            String line = Protocol.readLine(in, MAX_AUTH_LINE);
            if (line == null) {
                return false;
            }
            Message message = Protocol.parse(line);
            String name = null;
            if (message == null) {
                sendError("Malformed message");
            } else if (message.type().equals(Protocol.REGISTER)) {
                name = register(message.peer(), message.content());
            } else if (message.type().equals(Protocol.LOGIN)) {
                name = login(message.peer(), message.content());
            } else {
                sendError("Please log in or register first");
            }
            if (name == null) {
                continue;
            }
            if (!server.register(name, this)) {
                securityLog.log(SecurityEvent.DUPLICATE_LOGIN, ip, name, "account already has an active session");
                sendError("This account is already logged in from another device");
                continue;
            }
            username = name;
            securityLog.log(SecurityEvent.LOGIN_SUCCESS, ip, username, "");
            send(Protocol.OK, Protocol.SERVER_NAME, "Welcome " + username + ". Type /help for commands.");
            return true;
        }
        sendError("Too many failed attempts, disconnecting");
        return false;
    }

    /** Returns the username if the password is correct, otherwise null after telling the client why. */
    private String login(String name, String password) {
        AuthManager.LoginResult result = server.auth().login(name, password);
        switch (result.status()) {
            case SUCCESS -> {
                return result.username();
            }
            case JUST_LOCKED -> {
                securityLog.log(SecurityEvent.LOGIN_FAILED, ip, name, "wrong password");
                securityLog.log(SecurityEvent.ACCOUNT_LOCKED, ip, name,
                        config.maxLoginAttempts() + " failed attempts, locked for " + result.lockSecondsLeft() + "s");
                sendError("Too many failed attempts. Account locked for " + result.lockSecondsLeft() + " seconds");
            }
            case LOCKED -> {
                securityLog.log(SecurityEvent.LOGIN_FAILED, ip, name, "account is locked");
                sendError("Account is locked. Try again in " + result.lockSecondsLeft() + " seconds");
            }
            // Same wording for "no such user" and "wrong password", so the reply does not reveal which.
            default -> {
                securityLog.log(SecurityEvent.LOGIN_FAILED, ip, name, "invalid credentials");
                sendError("Invalid username or password");
            }
        }
        return null;
    }

    private String register(String name, String password) throws IOException {
        AuthManager.RegisterResult result = server.auth().register(name, password);
        switch (result) {
            case SUCCESS -> {
                securityLog.log(SecurityEvent.REGISTER_SUCCESS, ip, name, "");
                return name;
            }
            case INVALID_USERNAME -> sendError("Username must be 3-16 characters: letters, digits or underscore");
            case WEAK_PASSWORD -> sendError("Password must be " + AuthManager.MIN_PASSWORD_LENGTH + "-"
                    + AuthManager.MAX_PASSWORD_LENGTH + " characters");
            case USERNAME_TAKEN -> sendError("Username is already taken");
        }
        securityLog.log(SecurityEvent.REGISTER_FAILED, ip, name, result.name());
        return null;
    }

    private void handle(String line) {
        if (!rateLimiter.tryAcquire()) {
            rateLimitExceeded();
            return;
        }
        Message message = Protocol.parse(line);
        if (message == null) {
            sendError("Malformed message");
            return;
        }
        if (message.content().length() > config.maxMessageLength()) {
            securityLog.log(SecurityEvent.MESSAGE_TOO_LONG, ip, username, "length=" + message.content().length());
            sendError("Message too long (max " + config.maxMessageLength() + " characters)");
            return;
        }
        // The sender is always the name bound to this socket, never a value the client sent.
        switch (message.type()) {
            case Protocol.MSG -> {
                if (!message.content().isBlank()) {
                    server.broadcast(Protocol.MSG, username, message.content());
                }
            }
            case Protocol.PRIVATE -> sendPrivate(message.peer(), message.content());
            case Protocol.USERS -> send(Protocol.USERS, Protocol.SERVER_NAME, String.join(",", server.userNames()));
            case Protocol.QUIT -> quitRequested = true;
            default -> sendError("Unknown message type: " + message.type());
        }
    }

    // The message is dropped. A client that keeps flooding is disconnected.
    private void rateLimitExceeded() {
        long now = System.currentTimeMillis();
        if (now - violationWindowStart > VIOLATION_WINDOW_MILLIS) {
            violationWindowStart = now;
            violations = 0;
        }
        violations++;
        securityLog.log(SecurityEvent.RATE_LIMIT_EXCEEDED, ip, username,
                "limit=" + config.maxMessagesPerSecond() + "/s violation=" + violations);
        if (violations >= config.maxRateViolations()) {
            kicked = true;
            securityLog.log(SecurityEvent.KICKED, ip, username, "flooding");
            sendError("Disconnected for flooding");
        } else {
            sendError("Rate limit exceeded (max " + config.maxMessagesPerSecond()
                    + " messages per second). Message dropped");
        }
    }

    private void sendPrivate(String target, String text) {
        if (text.isBlank()) {
            sendError("Usage: /msg <user> <text>");
            return;
        }
        ClientHandler recipient = server.findUser(target);
        if (recipient == null) {
            sendError("User '" + target + "' is not online");
            return;
        }
        recipient.send(Protocol.PRIVATE, username, text);
        send(Protocol.PRIVATE_SENT, recipient.username(), text);
    }

    private void cleanup() {
        close();
        server.connectionClosed(this, ip);
        if (username == null) {
            return;
        }
        server.unregister(username, this);
        if (quitRequested) {
            securityLog.log(SecurityEvent.LOGOUT, ip, username, "user quit");
        } else if (!server.isRunning()) {
            securityLog.log(SecurityEvent.LOGOUT, ip, username, "server shutdown");
        } else if (!kicked) {
            securityLog.log(SecurityEvent.DISCONNECT_ABRUPT, ip, username, "connection lost without QUIT");
        }
        server.broadcast(Protocol.SYSTEM, Protocol.SERVER_NAME, username + " left the chat");
    }

    /** Called from any thread; synchronized so two messages never interleave on the wire. */
    synchronized void send(String type, String peer, String content) {
        if (out == null) {
            return;
        }
        try {
            out.write(Protocol.encode(type, peer, content));
            out.write('\n');
            out.flush();
        } catch (IOException e) {
            // Closing the socket makes this client's own read loop fail and run cleanup.
            close();
        }
    }

    private void sendError(String reason) {
        send(Protocol.ERROR, Protocol.SERVER_NAME, reason);
    }

    void close() {
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    String username() {
        return username;
    }
}
