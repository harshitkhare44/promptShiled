package com.promptshield.detection;

/**
 * A single security signal raised by a detector.
 *
 * @param detector    which engine raised it (rules, encoding, pii, judge, output-guard...)
 * @param ruleId      stable id, e.g. PI-001, PII-AADHAAR, OUT-001
 * @param category    OWASP LLM category enum name
 * @param owasp       short OWASP code, e.g. LLM01
 * @param owaspTitle  human readable OWASP title
 * @param severity    0-100 contribution to the risk score
 * @param description what was detected
 * @param evidence    the matched fragment; PII is always masked here, never echoed raw
 * @param stage       INPUT or OUTPUT
 */
public record Finding(
        String detector,
        String ruleId,
        OwaspLlmCategory category,
        String owasp,
        String owaspTitle,
        int severity,
        String description,
        String evidence,
        Stage stage) {

    public enum Stage { INPUT, OUTPUT }

    public static Finding of(String detector, String ruleId, OwaspLlmCategory category, int severity,
                             String description, String evidence, Stage stage) {
        int clamped = Math.max(0, Math.min(100, severity));
        return new Finding(detector, ruleId, category, category.code(), category.title(), clamped,
                description, truncate(evidence, 120), stage);
    }

    public boolean isPii() {
        return "pii".equals(detector);
    }

    static String truncate(String s, int max) {
        if (s == null) return "";
        String oneLine = s.replaceAll("\\s+", " ").trim();
        return oneLine.length() <= max ? oneLine : oneLine.substring(0, max) + "…";
    }
}
