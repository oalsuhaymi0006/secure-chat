package securechat.common;

/**
 * One protocol line: TYPE|PEER|CONTENT.
 * PEER is the other party: the sender when the server writes the line,
 * the target (or empty) when the client writes it.
 */
public record Message(String type, String peer, String content) {
}
