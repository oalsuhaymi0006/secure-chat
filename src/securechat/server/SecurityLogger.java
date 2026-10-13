package securechat.server;

import java.io.BufferedWriter;
import java.io.Closeable;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Appends security events as JSON Lines (one JSON object per line), a format
 * Splunk, Elastic and other SIEM tools ingest without a custom parser.
 * Passwords and message contents are never written.
 */
public class SecurityLogger implements Closeable {

    private static final int MAX_FIELD_LENGTH = 200;
    // ISO-8601 with UTC offset, e.g. 2026-10-12T23:48:07.139+03:00
    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSXXX");

    private final BufferedWriter writer;

    public SecurityLogger(Path file) throws IOException {
        if (file.getParent() != null) {
            Files.createDirectories(file.getParent());
        }
        this.writer = Files.newBufferedWriter(file, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    public synchronized void log(SecurityEvent event, String ip, String username, String detail) {
        String timestamp = OffsetDateTime.now().format(TIMESTAMP);
        String line = "{\"timestamp\":\"" + timestamp + "\""
                + ",\"event\":\"" + event.name() + "\""
                + ",\"severity\":\"" + event.severity() + "\""
                + ",\"ip\":\"" + escape(ip) + "\""
                + ",\"username\":\"" + escape(username) + "\""
                + ",\"detail\":\"" + escape(detail) + "\"}";
        System.out.println(line);
        try {
            writer.write(line);
            writer.newLine();
            writer.flush();
        } catch (IOException e) {
            System.err.println("Could not write security log: " + e.getMessage());
        }
    }

    /**
     * Usernames come from the network. Escaping quotes and control characters stops
     * an attacker from forging extra fields or extra log lines (log injection).
     */
    private static String escape(String value) {
        if (value == null || value.isEmpty()) {
            return "-";
        }
        if (value.length() > MAX_FIELD_LENGTH) {
            value = value.substring(0, MAX_FIELD_LENGTH);
        }
        StringBuilder escaped = new StringBuilder(value.length() + 8);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                escaped.append('\\').append(c);
            } else if (c < 0x20 || c == 0x7f) {
                escaped.append(String.format("\\u%04x", (int) c));
            } else {
                escaped.append(c);
            }
        }
        return escaped.toString();
    }

    @Override
    public synchronized void close() {
        try {
            writer.close();
        } catch (IOException ignored) {
        }
    }
}
