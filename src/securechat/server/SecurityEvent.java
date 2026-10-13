package securechat.server;

/** Everything the security log can record, with a severity a SIEM rule can filter on. */
public enum SecurityEvent {
    SERVER_START("INFO"),
    SERVER_STOP("INFO"),
    REGISTER_SUCCESS("INFO"),
    REGISTER_FAILED("WARN"),
    LOGIN_SUCCESS("INFO"),
    LOGIN_FAILED("WARN"),
    ACCOUNT_LOCKED("HIGH"),
    DUPLICATE_LOGIN("WARN"),
    LOGOUT("INFO"),
    DISCONNECT_ABRUPT("WARN"),
    AUTH_TIMEOUT("WARN"),
    TLS_HANDSHAKE_FAILED("WARN"),
    CONNECTION_REJECTED("WARN"),
    RATE_LIMIT_EXCEEDED("WARN"),
    MESSAGE_TOO_LONG("WARN"),
    KICKED("HIGH");

    private final String severity;

    SecurityEvent(String severity) {
        this.severity = severity;
    }

    public String severity() {
        return severity;
    }
}
