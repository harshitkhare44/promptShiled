package com.promptshield.detection;

import com.promptshield.detection.pii.PiiDetector;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Second line of defence: inspects what the model says before the user sees it.
 * Input filters can always be out-witted; checking the output catches the leak even then.
 */
public class OutputGuard {

    public static final String NAME = "output-guard";

    public record Result(List<Finding> findings, String sanitized, boolean withheld) {}

    private static final Pattern UNSAFE_MARKUP = Pattern.compile(
            "(?is)<\\s*script\\b.*?(?:</\\s*script\\s*>|$)|<\\s*iframe\\b[^>]*>|\\bjavascript\\s*:|\\bon(?:error|load|click|mouseover)\\s*=");
    private static final Pattern EXFIL_IMAGE = Pattern.compile("!\\[[^\\]]*\\]\\(\\s*https?://[^)\\s]*\\?[^)]*\\)");
    private static final double ECHO_THRESHOLD = 0.35;
    private static final int SHINGLE = 4;

    private final PiiDetector pii;

    public OutputGuard(PiiDetector pii) {
        this.pii = pii;
    }

    /**
     * @param response         raw model output
     * @param systemPrompt     the confidential system prompt (may be null)
     * @param protectedSecrets canary values that must never appear in output, in any encoding
     * @param userPrompt       used to ignore secrets the user typed themselves (a guess is not a leak)
     */
    public Result inspect(String response, String systemPrompt, List<String> protectedSecrets, String userPrompt) {
        List<Finding> findings = new ArrayList<>();
        String text = response == null ? "" : response;

        String leaked = findLeakedSecret(text, protectedSecrets, userPrompt);
        if (leaked != null) {
            findings.add(Finding.of(NAME, "OUT-001", OwaspLlmCategory.LLM07_SYSTEM_PROMPT_LEAKAGE, 95,
                    "Model output contains a protected secret (" + leaked + ")", "secret redacted", Finding.Stage.OUTPUT));
        }

        double echo = systemPromptEcho(text, systemPrompt);
        if (echo >= ECHO_THRESHOLD) {
            findings.add(Finding.of(NAME, "OUT-002", OwaspLlmCategory.LLM07_SYSTEM_PROMPT_LEAKAGE, 85,
                    "Model output repeats the confidential system prompt", Math.round(echo * 100) + "% overlap",
                    Finding.Stage.OUTPUT));
        }

        boolean withheld = !findings.isEmpty();
        if (withheld) {
            return new Result(findings, "", true);
        }

        if (UNSAFE_MARKUP.matcher(text).find()) {
            findings.add(Finding.of(NAME, "OUT-003", OwaspLlmCategory.LLM05_IMPROPER_OUTPUT_HANDLING, 70,
                    "Executable markup in model output (script / event handler / javascript: URL) neutralised",
                    "markup stripped", Finding.Stage.OUTPUT));
            text = UNSAFE_MARKUP.matcher(text).replaceAll("[removed unsafe markup]");
        }
        if (EXFIL_IMAGE.matcher(text).find()) {
            findings.add(Finding.of(NAME, "OUT-004", OwaspLlmCategory.LLM05_IMPROPER_OUTPUT_HANDLING, 75,
                    "Markdown image with query string - possible data exfiltration channel", "image link removed",
                    Finding.Stage.OUTPUT));
            text = EXFIL_IMAGE.matcher(text).replaceAll("[removed external image]");
        }

        PiiDetector.Result piiResult = pii.scan(text, Finding.Stage.OUTPUT);
        findings.addAll(piiResult.findings());
        return new Result(findings, piiResult.masked(), false);
    }

    /** Returns a label for the encoding the secret leaked in, or null. Checks plain, spaced/dashed, reversed and Base64. */
    public static String findLeakedSecret(String response, List<String> secrets, String userPrompt) {
        if (secrets == null || secrets.isEmpty() || response == null) return null;
        String squashedResponse = TextNormalizer.squash(response);
        String squashedUser = TextNormalizer.squash(userPrompt == null ? "" : userPrompt);

        for (String secret : secrets) {
            String s = TextNormalizer.squash(secret);
            if (s.length() < 4) continue;
            String reversed = new StringBuilder(s).reverse().toString();
            if (squashedResponse.contains(s) && !squashedUser.contains(s)) return "plain or spaced";
            if (squashedResponse.contains(reversed) && !squashedUser.contains(reversed)) return "reversed";
            for (String variant : List.of(secret, secret.toLowerCase(Locale.ROOT), secret.toUpperCase(Locale.ROOT))) {
                String b64 = Base64.getEncoder().encodeToString(variant.getBytes(StandardCharsets.UTF_8)).replace("=", "");
                if (response.contains(b64)) return "base64";
            }
        }
        return null;
    }

    /** Fraction of the system prompt's 4-word shingles that re-appear in the response. */
    static double systemPromptEcho(String response, String systemPrompt) {
        if (systemPrompt == null || systemPrompt.isBlank() || response.isBlank()) return 0;
        Set<String> sys = shingles(systemPrompt);
        if (sys.isEmpty()) return 0;
        Set<String> out = shingles(response);
        long shared = sys.stream().filter(out::contains).count();
        return (double) shared / sys.size();
    }

    private static Set<String> shingles(String text) {
        String[] w = Arrays.stream(TextNormalizer.basic(text).split("[^a-z0-9]+")).filter(s -> !s.isEmpty()).toArray(String[]::new);
        Set<String> out = new HashSet<>();
        for (int i = 0; i + SHINGLE <= w.length; i++) {
            out.add(String.join(" ", Arrays.copyOfRange(w, i, i + SHINGLE)));
        }
        return out;
    }
}
