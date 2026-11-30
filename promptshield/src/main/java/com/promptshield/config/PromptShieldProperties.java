package com.promptshield.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.Arrays;
import java.util.List;

/**
 * All tunables in one place. Every value can be overridden with an environment variable
 * (see application.yml), so the same image runs locally, in CI and in production.
 */
@ConfigurationProperties(prefix = "promptshield")
public record PromptShieldProperties(
        Policy policy,
        Llm llm,
        Judge judge,
        RateLimit rateLimit,
        Security security,
        Playground playground,
        boolean seedDemoData) {

    /** Risk thresholds (0-100) and request limits. */
    public record Policy(int blockThreshold, int flagThreshold, int maxPromptChars) {}

    /** Any OpenAI-compatible chat completions API (OpenAI, Groq, OpenRouter, Ollama...). */
    public record Llm(String apiKey, String baseUrl, String model, int timeoutSeconds) {
        public boolean configured() {
            return apiKey != null && !apiKey.isBlank();
        }
    }

    /** Second-opinion classifier, only consulted for prompts in the "gray zone". */
    public record Judge(boolean enabled, int grayZoneMin, int grayZoneMax, boolean failClosed) {}

    /** mode = local (in-memory token bucket) or rlaas (external Rate-Limiter-as-a-Service). */
    public record RateLimit(String mode, int capacity, int refillPerMinute, String rlaasUrl, boolean trustForwardedFor) {}

    /** apiKeys / allowedOrigins are comma-separated strings so they map cleanly from env vars. */
    public record Security(String apiKeys, String allowedOrigins, String auditSalt) {
        public List<String> apiKeyList() {
            return split(apiKeys);
        }

        public List<String> allowedOriginList() {
            return split(allowedOrigins);
        }

        private static List<String> split(String csv) {
            if (csv == null || csv.isBlank()) return List.of();
            return Arrays.stream(csv.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
        }
    }

    /** The public playground uses the simulated model by default so a public demo costs nothing. */
    public record Playground(boolean useRealLlm) {}
}
