package securechat.common;

import java.io.BufferedReader;
import java.io.IOException;
import java.util.regex.Pattern;

/**
 * Text protocol shared by client and server.
 * Every message is a single UTF-8 line: TYPE|PEER|CONTENT
 * Only CONTENT may contain '|', because it is always the last field.
 */
public final class Protocol {

    public static final String SEPARATOR = "|";
    public static final String SERVER_NAME = "server";

    // Client -> server, before login
    public static final String REGISTER = "REGISTER"; // REGISTER|<username>|<password>
    public static final String LOGIN = "LOGIN";       // LOGIN|<username>|<password>

    // Client -> server, after login
    public static final String USERS = "USERS";     // USERS||            (reply: USERS|server|a,b,c)
    public static final String QUIT = "QUIT";       // QUIT||

    // Both directions
    public static final String MSG = "MSG";         // MSG||<text>        -> MSG|<sender>|<text>
    public static final String PRIVATE = "PRIVATE"; // PRIVATE|<to>|<text> -> PRIVATE|<from>|<text>

    // Server -> client
    public static final String PRIVATE_SENT = "PRIVATE_SENT"; // PRIVATE_SENT|<to>|<text>
    public static final String SYSTEM = "SYSTEM";             // SYSTEM|server|<notice>
    public static final String OK = "OK";                     // OK|server|<info>
    public static final String ERROR = "ERROR";               // ERROR|server|<reason>

    private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9_]{3,16}");

    private Protocol() {
    }

    /** Thrown when a peer sends a line longer than the receiver is willing to buffer. */
    public static class LineTooLongException extends IOException {
        public LineTooLongException(int maxLength) {
            super("Line longer than " + maxLength + " characters");
        }
    }

    public static String encode(String type, String peer, String content) {
        return type + SEPARATOR + clean(peer).replace(SEPARATOR, "") + SEPARATOR + clean(content);
    }

    /** Returns null if the line is not a well-formed protocol message. */
    public static Message parse(String line) {
        if (line == null) {
            return null;
        }
        String[] parts = line.split("\\|", 3);
        if (parts.length != 3 || parts[0].isEmpty()) {
            return null;
        }
        return new Message(parts[0], parts[1], parts[2]);
    }

    /**
     * Like BufferedReader.readLine but gives up after maxLength characters, so a client
     * cannot exhaust server memory by sending an endless line. Returns null at end of stream.
     */
    public static String readLine(BufferedReader in, int maxLength) throws IOException {
        StringBuilder line = new StringBuilder();
        int c;
        while ((c = in.read()) != -1) {
            if (c == '\n') {
                int end = line.length();
                if (end > 0 && line.charAt(end - 1) == '\r') {
                    line.setLength(end - 1);
                }
                return line.toString();
            }
            if (line.length() >= maxLength) {
                throw new LineTooLongException(maxLength);
            }
            line.append((char) c);
        }
        return line.length() == 0 ? null : line.toString();
    }

    public static boolean isValidUsername(String name) {
        return name != null
                && USERNAME.matcher(name).matches()
                && !name.equalsIgnoreCase(SERVER_NAME);
    }

    // A line break inside a field would let a user forge a second protocol line.
    private static String clean(String field) {
        return field == null ? "" : field.replace("\r", " ").replace("\n", " ");
    }
}
