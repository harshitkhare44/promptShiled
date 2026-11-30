package com.promptshield.ratelimit;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TokenBucketRateLimiterTest {

    private final AtomicLong now = new AtomicLong(0);
    private final TokenBucketRateLimiter limiter = new TokenBucketRateLimiter(3, 60, now::get); // 1 token / second

    @Test
    void allowsBurstUpToCapacityThenRejects() {
        assertTrue(limiter.tryAcquire("a").allowed());
        assertTrue(limiter.tryAcquire("a").allowed());
        assertTrue(limiter.tryAcquire("a").allowed());
        RateLimiter.RateLimitResult denied = limiter.tryAcquire("a");
        assertFalse(denied.allowed());
        assertEquals(1, denied.retryAfterSeconds());
    }

    @Test
    void refillsOverTime() {
        for (int i = 0; i < 3; i++) limiter.tryAcquire("a");
        assertFalse(limiter.tryAcquire("a").allowed());
        now.addAndGet(1_000_000_000L); // +1s
        assertTrue(limiter.tryAcquire("a").allowed());
    }

    @Test
    void clientsAreIsolated() {
        for (int i = 0; i < 3; i++) limiter.tryAcquire("a");
        assertFalse(limiter.tryAcquire("a").allowed());
        assertTrue(limiter.tryAcquire("b").allowed());
    }
}
