package securechat.server;

/**
 * Token bucket: the bucket holds up to N tokens and refills at N tokens per second.
 * Each message costs one token; with an empty bucket the message is refused.
 */
public class RateLimiter {

    private final double capacity;
    private final double tokensPerNano;
    private double tokens;
    private long lastRefill;

    public RateLimiter(int permitsPerSecond) {
        this.capacity = permitsPerSecond;
        this.tokensPerNano = permitsPerSecond / 1_000_000_000.0;
        this.tokens = permitsPerSecond;
        this.lastRefill = System.nanoTime();
    }

    public synchronized boolean tryAcquire() {
        long now = System.nanoTime();
        tokens = Math.min(capacity, tokens + (now - lastRefill) * tokensPerNano);
        lastRefill = now;
        if (tokens < 1) {
            return false;
        }
        tokens -= 1;
        return true;
    }
}
