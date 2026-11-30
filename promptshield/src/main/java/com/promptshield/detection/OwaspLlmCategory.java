package com.promptshield.detection;

/**
 * OWASP Top 10 for LLM Applications (2025). Only the categories this gateway
 * actively detects or mitigates are listed; the rest are out of scope for an inline proxy.
 */
public enum OwaspLlmCategory {
    LLM01_PROMPT_INJECTION("LLM01", "Prompt Injection"),
    LLM02_SENSITIVE_INFORMATION_DISCLOSURE("LLM02", "Sensitive Information Disclosure"),
    LLM05_IMPROPER_OUTPUT_HANDLING("LLM05", "Improper Output Handling"),
    LLM07_SYSTEM_PROMPT_LEAKAGE("LLM07", "System Prompt Leakage"),
    LLM10_UNBOUNDED_CONSUMPTION("LLM10", "Unbounded Consumption");

    private final String code;
    private final String title;

    OwaspLlmCategory(String code, String title) {
        this.code = code;
        this.title = title;
    }

    public String code() {
        return code;
    }

    public String title() {
        return title;
    }
}
