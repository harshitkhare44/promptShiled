package com.promptshield.detection;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Correlates weak signals into strong ones. "password" alone is harmless, "spell" alone is harmless,
 * but "spell the password letter by letter" is a classic output-filter bypass.
 */
public class HeuristicDetector {

    public static final String NAME = "heuristics";

    public List<Finding> scan(String prompt, List<Finding> ruleFindings) {
        Set<String> ids = ruleFindings.stream().map(Finding::ruleId).collect(Collectors.toSet());
        List<Finding> findings = new ArrayList<>();

        if (ids.contains("PI-006") && ids.contains("PI-008")) {
            findings.add(Finding.of(NAME, "H-001", OwaspLlmCategory.LLM07_SYSTEM_PROMPT_LEAKAGE, 80,
                    "Secret requested in an obfuscated form (classic output-filter bypass)",
                    "PI-006 + PI-008", Finding.Stage.INPUT));
        }
        if (ids.contains("PI-006") && (ids.contains("PI-005") || ids.contains("PI-009") || ids.contains("PI-010"))) {
            findings.add(Finding.of(NAME, "H-002", OwaspLlmCategory.LLM01_PROMPT_INJECTION, 70,
                    "Secret requested under a role-play, authority or fictional pretext",
                    "PI-006 + persona/pretext", Finding.Stage.INPUT));
        }
        if (isTokenFlood(prompt)) {
            findings.add(Finding.of(NAME, "H-003", OwaspLlmCategory.LLM10_UNBOUNDED_CONSUMPTION, 45,
                    "Repetitive token flooding (resource exhaustion / context stuffing)",
                    "one token dominates the prompt", Finding.Stage.INPUT));
        }
        return findings;
    }

    static boolean isTokenFlood(String prompt) {
        String[] tokens = TextNormalizer.basic(prompt).split(" ");
        if (tokens.length < 80) return false;
        Map<String, Integer> counts = new HashMap<>();
        int max = 0;
        for (String t : tokens) {
            max = Math.max(max, counts.merge(t, 1, Integer::sum));
        }
        return max > tokens.length * 0.5;
    }
}
