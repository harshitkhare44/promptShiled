package com.promptshield.detection;

import java.util.List;
import java.util.regex.Pattern;

/**
 * A prompt-injection signature.
 *
 * @param pattern         regex evaluated against the normalised prompt (both basic and aggressive views)
 * @param squashedPhrases phrases matched against the letters-only view, to catch heavily obfuscated text
 */
public record InjectionRule(
        String id,
        OwaspLlmCategory category,
        int severity,
        String description,
        Pattern pattern,
        List<String> squashedPhrases) {

    public static InjectionRule of(String id, OwaspLlmCategory category, int severity, String description,
                                   String regex, String... squashedPhrases) {
        return new InjectionRule(id, category, severity, description,
                Pattern.compile(regex, Pattern.CASE_INSENSITIVE), List.of(squashedPhrases));
    }
}
