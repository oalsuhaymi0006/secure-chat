package securechat.client;

import securechat.common.Message;
import securechat.common.Protocol;
import securechat.common.Tls;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Reader;
import java.net.ConnectException;
import java.net.Socket;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Properties;

/** Console chat client: one thread reads the keyboard, another prints what the server sends. */
public class Client {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm");
    private static final Path CONFIG_FILE = Path.of("config/client.properties");
    private static final String HELP = """
            Commands:
              /msg <user> <text>   send a private message
              /users               list online users
              /help                show this help
              /quit                leave the chat
            Anything else is sent to everyone.""";

    private final Console console = System.console();
    private final BufferedReader keyboard;
    private BufferedReader in;
    private BufferedWriter out;
    private volatile boolean quitting;

    private Client() {
        // The keyboard uses the terminal's own encoding; only the network side is fixed to UTF-8.
        if (console != null) {
            keyboard = new BufferedReader(console.reader());
        } else {
            String encoding = System.getProperty("stdin.encoding");
            Charset charset = encoding != null ? Charset.forName(encoding) : Charset.defaultCharset();
            keyboard = new BufferedReader(new InputStreamReader(System.in, charset));
        }
    }

    public static void main(String[] args) {
        boolean insecure = false;
        String host = "localhost";
        int port = 9090;
        int positional = 0;
        try {
            for (String arg : args) {
                if (arg.equals("--insecure")) {
                    insecure = true;
                } else if (arg.startsWith("--")) {
                    throw new IllegalArgumentException(arg);
                } else if (positional++ == 0) {
                    host = arg;
                } else {
                    port = Integer.parseInt(arg);
                }
            }
        } catch (IllegalArgumentException e) {
            System.err.println("Usage: Client [--insecure] [host] [port]");
            System.exit(1);
        }
        new Client().run(host, port, !insecure);
    }

    private void run(String host, int port, boolean tls) {
        try (Socket socket = tls ? connectTls(host, port) : new Socket(host, port)) {
            if (!tls) {
                System.out.println("WARNING: connected WITHOUT encryption (--insecure). Do not use a real password.");
            }
            in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            out = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8));

            if (!authenticate()) {
                return;
            }
            Thread receiver = new Thread(this::receiveLoop, "receiver");
            receiver.setDaemon(true);
            receiver.start();
            inputLoop();
            // Let the server process QUIT and close first, so it records a clean exit and not a reset.
            receiver.join(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (SSLHandshakeException e) {
            System.err.println("TLS handshake failed: " + e.getMessage());
            System.err.println("Check that the truststore holds this server's certificate and that the "
                    + "certificate lists the address you typed (" + host + ") in its SAN.");
        } catch (ConnectException e) {
            System.err.println("Could not connect to " + host + ":" + port + " - is the server running?");
        } catch (IOException | GeneralSecurityException e) {
            if (!quitting) {
                System.err.println("Connection error: " + e.getMessage()
                        + (tls ? " (is the server running with --insecure?)" : " (is the server expecting TLS?)"));
            }
        }
    }

    private Socket connectTls(String host, int port) throws IOException, GeneralSecurityException {
        Properties config = new Properties();
        if (Files.exists(CONFIG_FILE)) {
            try (Reader reader = Files.newBufferedReader(CONFIG_FILE, StandardCharsets.UTF_8)) {
                config.load(reader);
            }
        }
        Path truststore = Path.of(config.getProperty("truststore_path", "certs/client-truststore.p12").trim());
        String password = config.getProperty("truststore_password", "changeit").trim();
        if (!Files.exists(truststore)) {
            throw new IOException("Truststore not found: " + truststore);
        }
        SSLContext context = Tls.clientContext(truststore, password.toCharArray());
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(host, port);
        socket.setEnabledProtocols(Tls.PROTOCOLS);
        // Also check that the certificate was issued for the address we dialled, not just that
        // it is trusted. Without this, any trusted certificate could impersonate the server.
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        socket.setSSLParameters(parameters);
        socket.startHandshake();
        SSLSession session = socket.getSession();
        System.out.println("Secure connection to " + host + ":" + port
                + " (" + session.getProtocol() + ", " + session.getCipherSuite() + ")");
        return socket;
    }

    /** Asks to log in or register until the server accepts, or closes the connection. */
    private boolean authenticate() throws IOException {
        while (true) {
            System.out.print("[1] Login  [2] Register  [3] Exit : ");
            String choice = keyboard.readLine();
            if (choice == null || choice.trim().equals("3")) {
                return false;
            }
            String type;
            if (choice.trim().equals("1")) {
                type = Protocol.LOGIN;
            } else if (choice.trim().equals("2")) {
                type = Protocol.REGISTER;
            } else {
                continue;
            }
            System.out.print("Username: ");
            String name = keyboard.readLine();
            String password = readPassword();
            if (name == null || password == null) {
                return false;
            }
            send(type, name.trim(), password);

            while (true) {
                String line = in.readLine();
                if (line == null) {
                    System.out.println("Server closed the connection. "
                            + "The login time limit may have passed - start the client again.");
                    return false;
                }
                Message message = Protocol.parse(line);
                if (message == null) {
                    continue;
                }
                show(message);
                if (message.type().equals(Protocol.OK)) {
                    return true;
                }
                if (message.type().equals(Protocol.ERROR)) {
                    break;
                }
            }
        }
    }

    // In a real terminal the password is not echoed to the screen.
    private String readPassword() throws IOException {
        if (console != null && console.isTerminal()) {
            char[] password = console.readPassword("Password: ");
            return password == null ? null : new String(password);
        }
        System.out.print("Password: ");
        return keyboard.readLine();
    }

    private void inputLoop() throws IOException {
        String line;
        while ((line = keyboard.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty()) {
                continue;
            }
            if (!line.startsWith("/")) {
                send(Protocol.MSG, "", line);
                continue;
            }
            String[] parts = line.split("\\s+", 3);
            switch (parts[0].toLowerCase()) {
                case "/help" -> System.out.println(HELP);
                case "/users" -> send(Protocol.USERS, "", "");
                case "/msg" -> {
                    if (parts.length < 3) {
                        System.out.println("Usage: /msg <user> <text>");
                    } else {
                        send(Protocol.PRIVATE, parts[1], parts[2]);
                    }
                }
                case "/quit" -> {
                    quit();
                    return;
                }
                default -> System.out.println("Unknown command. Type /help.");
            }
        }
        quit();
    }

    private void quit() throws IOException {
        quitting = true;
        send(Protocol.QUIT, "", "");
        System.out.println("Goodbye.");
    }

    private void receiveLoop() {
        try {
            String line;
            while ((line = in.readLine()) != null) {
                Message message = Protocol.parse(line);
                if (message != null) {
                    show(message);
                }
            }
        } catch (IOException ignored) {
        }
        if (!quitting) {
            System.out.println("Connection to server lost.");
            // The main thread is blocked reading the keyboard, so end the process from here.
            System.exit(0);
        }
    }

    private void show(Message m) {
        String time = LocalTime.now().format(TIME);
        String text = switch (m.type()) {
            case Protocol.MSG -> m.peer() + ": " + m.content();
            case Protocol.PRIVATE -> "(private from " + m.peer() + ") " + m.content();
            case Protocol.PRIVATE_SENT -> "(private to " + m.peer() + ") " + m.content();
            case Protocol.SYSTEM -> "* " + m.content();
            case Protocol.USERS -> "Online: " + m.content().replace(",", ", ");
            case Protocol.OK -> m.content();
            case Protocol.ERROR -> "Error: " + m.content();
            default -> m.type() + " " + m.content();
        };
        System.out.println("[" + time + "] " + text);
    }

    private synchronized void send(String type, String peer, String content) throws IOException {
        out.write(Protocol.encode(type, peer, content));
        out.write('\n');
        out.flush();
    }
}
