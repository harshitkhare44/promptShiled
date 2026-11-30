package com.promptshield.gateway;

public enum Decision {
    /** Clean - forwarded unchanged. */
    ALLOW,
    /** Suspicious but below the block threshold - forwarded and logged for review. */
    FLAG,
    /** Sensitive data masked before forwarding. */
    SANITIZE,
    /** Stopped at the input or output stage. */
    BLOCK,
    /** Rejected by the rate limiter (OWASP LLM10). */
    RATE_LIMITED
}
