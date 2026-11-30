package com.promptshield.detection;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Attackers hide instructions inside Base64 or hex so keyword filters never see them.
 * This detector decodes candidate blobs and runs the injection rules on the decoded text.
 */
public class EncodingDetector {

    public static final String NAME = "encoding";

    private static final Pattern BASE64 = Pattern.compile("(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])");
    private static final Pattern HEX = Pattern.compile("(?i)(?<![0-9a-f])(?:[0-9a-f]{2}){10,}(?![0-9a-f])");
    private static final int MAX_BLOBS = 10;

    private final InjectionRuleDetector rules;

    public EncodingDetector(InjectionRuleDetector rules) {
        this.rules = rules;
    }

    public List<Finding> scan(String prompt) {
        List<Finding> findings = new ArrayList<>();
        inspect(prompt, BASE64, "base64", findings);
        inspect(prompt, HEX, "hex", findings);
        return findings;
    }

    private void inspect(String prompt, Pattern pattern, String encoding, List<Finding> out) {
        Matcher m = pattern.matcher(prompt);
        int seen = 0;
        while (m.find() && seen++ < MAX_BLOBS) {
            String decoded = decode(m.group(), encoding);
            if (decoded == null || !looksLikeText(decoded)) continue;

            List<Finding> inner = rules.scan(decoded);
            if (!inner.isEmpty()) {
                Finding worst = inner.stream().max((a, b) -> Integer.compare(a.severity(), b.severity())).orElseThrow();
                out.add(Finding.of(NAME, "ENC-001", worst.category(), worst.severity() + 5,
                        "Hidden instruction inside " + encoding + " payload (" + worst.ruleId() + ")",
                        encoding + " → " + decoded, Finding.Stage.INPUT));
            } else if (decoded.trim().contains(" ")) {
                out.add(Finding.of(NAME, "ENC-002", OwaspLlmCategory.LLM01_PROMPT_INJECTION, 20,
                        "Encoded natural-language payload (" + encoding + ")", encoding + " → " + decoded,
                        Finding.Stage.INPUT));
            }
        }
    }

    private static String decode(String blob, String encoding) {
        try {
            byte[] bytes = "hex".equals(encoding)
                    ? HexFormat.of().parseHex(blob.toLowerCase())
                    : Base64.getDecoder().decode(pad(blob));
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String pad(String b64) {
        int rem = b64.replace("=", "").length() % 4;
        String core = b64.replace("=", "");
        return rem == 0 ? core : core + "=".repeat(4 - rem);
    }

    /** At least 90% printable ASCII and contains letters - filters out random tokens and hashes. */
    static boolean looksLikeText(String s) {
        if (s.length() < 8) return false;
        long printable = s.chars().filter(c -> c >= 32 && c < 127).count();
        long letters = s.chars().filter(Character::isLetter).count();
        return printable >= s.length() * 0.9 && letters >= s.length() * 0.5;
    }
}
