package securechat.server;

import securechat.common.Protocol;
import securechat.common.Tls;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import java.io.IOException;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** Accepts connections and hands each one to a worker thread from a fixed pool. */
public class Server {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final ServerConfig config;
    private final boolean tlsEnabled;
    private final ExecutorService pool;
    private final AuthManager auth;
    private final SecurityLogger securityLog;

    // Every open socket, including clients that have not logged in yet.
    private final Set<ClientHandler> connections = ConcurrentHashMap.newKeySet();
    // Logged-in users, keyed by lower-case username. One entry per account = one session per account.
    private final Map<String, ClientHandler> users = new ConcurrentHashMap<>();
    private final Map<String, Integer> connectionsPerIp = new ConcurrentHashMap<>();

    private volatile ServerSocket serverSocket;
    private volatile boolean running;

    public Server(ServerConfig config, boolean tlsEnabled) throws IOException {
        this.config = config;
        this.tlsEnabled = tlsEnabled;
        this.pool = Executors.newFixedThreadPool(config.maxClients());
        this.auth = new AuthManager(config.usersFile(), config.pbkdf2Iterations(),
                config.maxLoginAttempts(), config.lockoutSeconds());
        this.securityLog = new SecurityLogger(config.securityLogFile());
    }

    public static void main(String[] args) {
        boolean insecure = false;
        String configFile = "config/server.properties";
        for (String arg : args) {
            if (arg.equals("--insecure")) {
                insecure = true;
            } else if (arg.startsWith("--")) {
                System.err.println("Usage: Server [--insecure] [config-file]");
                System.exit(1);
            } else {
                configFile = arg;
            }
        }
        try {
            Server server = new Server(ServerConfig.load(Path.of(configFile)), !insecure);
            // Runs on Ctrl+C so clients are told and sockets are closed cleanly.
            Runtime.getRuntime().addShutdownHook(new Thread(server::shutdown, "shutdown-hook"));
            server.start();
        } catch (IllegalArgumentException e) {
            System.err.println("Invalid configuration: " + e.getMessage());
            System.exit(1);
        } catch (IOException | GeneralSecurityException e) {
            System.err.println("Server failed to start: " + e.getMessage());
            System.exit(1);
        }
    }

    public void start() throws IOException, GeneralSecurityException {
        serverSocket = tlsEnabled ? openTlsSocket() : new ServerSocket(config.port());
        running = true;
        String mode = tlsEnabled ? "TLS 1.2/1.3" : "PLAINTEXT (--insecure)";
        if (!tlsEnabled) {
            log("WARNING: encryption is OFF. Passwords and messages travel in clear text. Demo use only.");
        }
        log("Server listening on port " + config.port() + " [" + mode + "], max clients: " + config.maxClients());
        securityLog.log(SecurityEvent.SERVER_START, null, null, "port=" + config.port() + " mode=" + mode);

        while (running) {
            Socket socket;
            try {
                socket = serverSocket.accept();
            } catch (IOException e) {
                if (running) {
                    log("Accept failed: " + e.getMessage());
                }
                continue;
            }
            String ip = socket.getInetAddress().getHostAddress();
            if (connections.size() >= config.maxClients()) {
                reject(socket, ip, "Server is full, try again later");
            } else if (!acquireIpSlot(ip)) {
                reject(socket, ip, "Too many connections from your IP address");
            } else {
                ClientHandler handler = new ClientHandler(socket, this);
                connections.add(handler);
                pool.execute(handler);
            }
        }
    }

    private ServerSocket openTlsSocket() throws IOException, GeneralSecurityException {
        if (!Files.exists(config.keystorePath())) {
            throw new IOException("Keystore not found: " + config.keystorePath()
                    + " (run gen-certs.bat first, or start with --insecure)");
        }
        SSLContext context = Tls.serverContext(config.keystorePath(), config.keystorePassword().toCharArray());
        SSLServerSocket socket = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(config.port());
        socket.setEnabledProtocols(Tls.PROTOCOLS);
        return socket;
    }

    /** Stops accepting, notifies and disconnects everyone, then waits for workers to finish. */
    public void shutdown() {
        if (!running) {
            return;
        }
        running = false;
        log("Shutting down...");
        try {
            serverSocket.close();
        } catch (IOException ignored) {
        }
        broadcast(Protocol.SYSTEM, Protocol.SERVER_NAME, "Server is shutting down");
        for (ClientHandler handler : connections) {
            handler.close();
        }
        pool.shutdown();
        try {
            if (!pool.awaitTermination(5, TimeUnit.SECONDS)) {
                pool.shutdownNow();
            }
        } catch (InterruptedException e) {
            pool.shutdownNow();
            Thread.currentThread().interrupt();
        }
        securityLog.log(SecurityEvent.SERVER_STOP, null, null, "graceful shutdown");
        securityLog.close();
        log("Server stopped.");
    }

    /** Atomically claims a username. Returns false if that account already has a session. */
    boolean register(String username, ClientHandler handler) {
        return users.putIfAbsent(key(username), handler) == null;
    }

    void unregister(String username, ClientHandler handler) {
        users.remove(key(username), handler);
    }

    void connectionClosed(ClientHandler handler, String ip) {
        if (connections.remove(handler)) {
            connectionsPerIp.computeIfPresent(ip, (k, count) -> count <= 1 ? null : count - 1);
        }
    }

    ClientHandler findUser(String username) {
        return users.get(key(username));
    }

    List<String> userNames() {
        return users.values().stream().map(ClientHandler::username).sorted().toList();
    }

    void broadcast(String type, String peer, String content) {
        for (ClientHandler handler : users.values()) {
            handler.send(type, peer, content);
        }
    }

    ServerConfig config() {
        return config;
    }

    AuthManager auth() {
        return auth;
    }

    SecurityLogger securityLog() {
        return securityLog;
    }

    boolean isRunning() {
        return running;
    }

    static void log(String text) {
        System.out.println("[" + LocalTime.now().format(TIME) + "] " + text);
    }

    private static String key(String username) {
        return username.toLowerCase(Locale.ROOT);
    }

    // Only the accept thread adds, so check-then-increment inside compute() is enough.
    private boolean acquireIpSlot(String ip) {
        boolean[] granted = {false};
        connectionsPerIp.compute(ip, (k, count) -> {
            int current = count == null ? 0 : count;
            if (current >= config.maxConnectionsPerIp()) {
                return count;
            }
            granted[0] = true;
            return current + 1;
        });
        return granted[0];
    }

    private void reject(Socket socket, String ip, String reason) {
        securityLog.log(SecurityEvent.CONNECTION_REJECTED, ip, null, reason);
        try (socket) {
            // Over TLS a reply would need a full handshake on the accept thread, which a
            // hostile client could stall. So only plaintext mode explains the rejection.
            if (!tlsEnabled) {
                OutputStream out = socket.getOutputStream();
                String line = Protocol.encode(Protocol.ERROR, Protocol.SERVER_NAME, reason) + "\n";
                out.write(line.getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (IOException ignored) {
        }
    }
}
