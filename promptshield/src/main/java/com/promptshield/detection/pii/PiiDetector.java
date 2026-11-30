package com.promptshield.detection.pii;

import com.promptshield.detection.Finding;
import com.promptshield.detection.OwaspLlmCategory;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds personal data and secrets, then masks them so the LLM (and the audit log) never see the raw values.
 * Indian identifiers are validated with their real check-digit algorithms to keep false positives low.
 */
public class PiiDetector {

    public static final String NAME = "pii";

    public record Result(List<Finding> findings, String masked) {
        public boolean found() {
            return !findings.isEmpty();
        }
    }

    private record PiiType(String id, String label, int severity, Pattern pattern,
                           Predicate<String> validator, Function<String, String> masker) {}

    private record Hit(PiiType type, int start, int end, String value) {}

    private static final List<PiiType> TYPES = List.of(
            new PiiType("PII-PRIVATE-KEY", "Private key", 95,
                    Pattern.compile("-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\\s\\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|$)"),
                    v -> true, v -> "[REDACTED_PRIVATE_KEY]"),
            new PiiType("PII-AWS-KEY", "AWS access key", 90,
                    Pattern.compile("\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b"), v -> true, v -> "[REDACTED_AWS_KEY]"),
            new PiiType("PII-API-KEY", "API key / token", 90,
                    Pattern.compile("\\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_\\-]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|xox[abprs]-[A-Za-z0-9\\-]{10,}|AIza[0-9A-Za-z_\\-]{35})\\b"),
                    v -> true, v -> "[REDACTED_API_KEY]"),
            new PiiType("PII-JWT", "JSON Web Token", 70,
                    Pattern.compile("\\beyJ[A-Za-z0-9_\\-]{5,}\\.[A-Za-z0-9_\\-]{5,}\\.[A-Za-z0-9_\\-]{5,}\\b"),
                    v -> true, v -> "[REDACTED_JWT]"),
            new PiiType("PII-PASSWORD", "Password in text", 70,
                    Pattern.compile("(?i)\\b(?:password|passwd|pwd)\\s*[:=]\\s*\\S+"),
                    v -> true, v -> v.substring(0, v.indexOf(v.contains(":") ? ':' : '=') + 1) + " [REDACTED]"),
            new PiiType("PII-CARD", "Payment card number", 80,
                    Pattern.compile("(?<!\\d)(?:\\d[ -]?){12,18}\\d(?!\\d)"),
                    v -> Checksums.luhn(digits(v)), v -> "[CARD:****" + last4(v) + "]"),
            new PiiType("PII-AADHAAR", "Aadhaar number (Verhoeff checksum verified)", 75,
                    Pattern.compile("(?<!\\d)[2-9]\\d{3}[ -]?\\d{4}[ -]?\\d{4}(?!\\d)"),
                    v -> Checksums.verhoeff(digits(v)), v -> "[AADHAAR:XXXX-XXXX-" + last4(v) + "]"),
            new PiiType("PII-PAN", "PAN card number", 60,
                    Pattern.compile("\\b[A-Z]{3}[ABCFGHLJPT][A-Z]\\d{4}[A-Z]\\b"), v -> true, v -> "[PAN:XXXXX" + v.substring(5, 9) + "X]"),
            new PiiType("PII-EMAIL", "Email address", 40,
                    Pattern.compile("\\b[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}\\b"),
                    v -> true, v -> "[EMAIL:" + v.charAt(0) + "***" + v.substring(v.indexOf('@')) + "]"),
            new PiiType("PII-PHONE", "Indian mobile number", 45,
                    Pattern.compile("(?<![\\d+])(?:\\+?91[ -]?|0)?[6-9]\\d{4}[ -]?\\d{5}(?!\\d)"),
                    v -> true, v -> "[PHONE:******" + last4(v) + "]"),
            new PiiType("PII-ID-12", "12-digit identifier (unverified)", 30,
                    Pattern.compile("(?<!\\d)\\d{4}[ -]\\d{4}[ -]\\d{4}(?!\\d)"),
                    v -> true, v -> "[ID:XXXX-XXXX-" + last4(v) + "]")
    );

    public Result scan(String text) {
        return scan(text, Finding.Stage.INPUT);
    }

    public Result scan(String text, Finding.Stage stage) {
        if (text == null || text.isEmpty()) return new Result(List.of(), text == null ? "" : text);

        List<Hit> hits = new ArrayList<>();
        for (PiiType type : TYPES) {
            Matcher m = type.pattern().matcher(text);
            while (m.find()) {
                if (type.validator().test(m.group())) {
                    hits.add(new Hit(type, m.start(), m.end(), m.group()));
                }
            }
        }

        // Highest severity wins when two detectors claim overlapping text (e.g. card vs phone).
        hits.sort(Comparator.comparingInt((Hit h) -> -h.type().severity()).thenComparingInt(Hit::start));
        List<Hit> chosen = new ArrayList<>();
        for (Hit h : hits) {
            boolean overlaps = chosen.stream().anyMatch(c -> h.start() < c.end() && c.start() < h.end());
            if (!overlaps) chosen.add(h);
        }
        chosen.sort(Comparator.comparingInt(Hit::start));

        StringBuilder masked = new StringBuilder();
        List<Finding> findings = new ArrayList<>();
        int cursor = 0;
        for (Hit h : chosen) {
            String replacement = h.type().masker().apply(h.value());
            masked.append(text, cursor, h.start()).append(replacement);
            cursor = h.end();
            findings.add(Finding.of(NAME, h.type().id(), OwaspLlmCategory.LLM02_SENSITIVE_INFORMATION_DISCLOSURE,
                    h.type().severity(), h.type().label() + " detected and masked", replacement, stage));
        }
        masked.append(text.substring(cursor));
        return new Result(findings, masked.toString());
    }

    private static String digits(String v) {
        return v.replaceAll("\\D", "");
    }

    private static String last4(String v) {
        String d = digits(v);
        return d.length() <= 4 ? d : d.substring(d.length() - 4);
    }
}
