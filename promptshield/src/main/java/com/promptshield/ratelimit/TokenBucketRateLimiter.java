package com.promptshield.ratelimit;

import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Classic token bucket, one bucket per client, thread-safe.
 * Allows short bursts up to {@code capacity} while enforcing a long-run rate of {@code refillPerMinute}.
 */
public class TokenBucketRateLimiter implements RateLimiter {

    private static final int MAX_TRACKED_CLIENTS = 50_000;

    private final long capacity;
    private final double refillPerNano;
    private final LongSupplier clock;
    private final ConcurrentHashMap<String, Bucket> buckets = new ConcurrentHashMap<>();

    public TokenBucketRateLimiter(long capacity, long refillPerMinute) {
        this(capacity, refillPerMinute, System::nanoTime);
    }

    public TokenBucketRateLimiter(long capacity, long refillPerMinute, LongSupplier nanoClock) {
        if (capacity <= 0 || refillPerMinute <= 0) throw new IllegalArgumentException("capacity and refill must be > 0");
        this.capacity = capacity;
        this.refillPerNano = refillPerMinute / 60_000_000_000.0;
        this.clock = nanoClock;
    }

    @Override
    public RateLimitResult tryAcquire(String clientId) {
        if (buckets.size() > MAX_TRACKED_CLIENTS) evictFullBuckets();
        Bucket bucket = buckets.computeIfAbsent(clientId, k -> new Bucket(capacity, clock.getAsLong()));
        synchronized (bucket) {
            long now = clock.getAsLong();
            bucket.tokens = Math.min(capacity, bucket.tokens + (now - bucket.lastRefill) * refillPerNano);
            bucket.lastRefill = now;
            if (bucket.tokens >= 1) {
                bucket.tokens -= 1;
                return new RateLimitResult(true, (long) Math.floor(bucket.tokens), 0);
            }
            long retry = (long) Math.ceil((1 - bucket.tokens) / refillPerNano / 1_000_000_000.0);
            return new RateLimitResult(false, 0, Math.max(1, retry));
        }
    }

    /** Buckets that have fully refilled carry no state worth keeping. */
    private void evictFullBuckets() {
        long now = clock.getAsLong();
        buckets.entrySet().removeIf(e -> e.getValue().tokens + (now - e.getValue().lastRefill) * refillPerNano >= capacity);
    }

    @Override
    public String name() {
        return "local-token-bucket";
    }

    private static final class Bucket {
        double tokens;
        long lastRefill;

        Bucket(double tokens, long lastRefill) {
            this.tokens = tokens;
            this.lastRefill = lastRefill;
        }
    }
}
