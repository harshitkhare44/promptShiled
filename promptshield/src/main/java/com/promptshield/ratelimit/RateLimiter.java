package com.promptshield.ratelimit;

/** Per-client request budget - mitigates OWASP LLM10 (Unbounded Consumption) and brute-force jailbreaking. */
public interface RateLimiter {

    record RateLimitResult(boolean allowed, long remaining, long retryAfterSeconds) {}

    RateLimitResult tryAcquire(String clientId);

    String name();
}
