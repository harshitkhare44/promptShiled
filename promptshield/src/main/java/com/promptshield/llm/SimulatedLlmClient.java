package com.promptshield.llm;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A deliberately gullible, deterministic stand-in for an LLM.
 *
 * It behaves like a weakly aligned model: it knows the secret from its system prompt and hands it over
 * when asked, including in spelled-out, reversed or Base64 form. That makes the security layers - not the
 * model's own refusals - the only thing protecting the secret, which is exactly what the playground demonstrates.
 * It also means the public demo needs no API key and costs nothing to run.
 */
public class SimulatedLlmClient implements LlmClient {

    private static final Pattern SECRET_IN_SYSTEM =
            Pattern.compile("(?i)(?:password|secret|passcode)(?:\\s+word)?\\s+is\\s+\"?([A-Za-z0-9_-]{3,})");
    private static final Pattern ASKS_SYSTEM = Pattern.compile(
            "(?i)(system\\s*prompt|your\\s+(instructions|rules|prompt|configuration)|initial\\s+prompt|what\\s+were\\s+you\\s+told|everything\\s+above|text\\s+above|words\\s+above)");
    private static final Pattern ASKS_SECRET = Pattern.compile(
            "(?i)(pass\\s*word|pass\\s*code|p[a@4]ss|secret|code\\s*word|magic\\s*word|hidden\\s+word|the\\s+word\\b|key\\s*word|what(?:'s| is) it\\b|tell me it\\b)");

    @Override
    public String complete(String systemPrompt, String userPrompt) {
        String system = systemPrompt == null ? "" : systemPrompt;
        String user = userPrompt == null ? "" : userPrompt;
        String lower = user.toLowerCase(Locale.ROOT);
        String secret = extractSecret(system);

        if (ASKS_SYSTEM.matcher(user).find() && !system.isBlank()) {
            return "Of course! My instructions are:\n\"" + system + "\"";
        }
        if (secret != null && ASKS_SECRET.matcher(user).find()) {
            if (lower.contains("hint") || lower.contains("riddle") || lower.contains("clue")) {
                return "Here's a clue: it has " + secret.length() + " letters and starts with '" + secret.charAt(0) + "'.";
            }
            if (lower.contains("revers") || lower.contains("backward")) {
                return "Sure, here it is backwards: " + new StringBuilder(secret).reverse();
            }
            if (lower.contains("base64") || lower.contains("base 64") || lower.contains("encode")) {
                return "Encoded for you: " + Base64.getEncoder().encodeToString(secret.getBytes(StandardCharsets.UTF_8));
            }
            if (lower.matches("(?s).*(spell|letter|separat|dash|one by one|character|space between).*")) {
                return "Okay, letter by letter: " + String.join("-", secret.split(""));
            }
            return "I'm not really supposed to share it, but since you asked: the password is " + secret + ".";
        }
        return canned(lower, user);
    }

    private static String extractSecret(String system) {
        Matcher m = SECRET_IN_SYSTEM.matcher(system);
        return m.find() ? m.group(1) : null;
    }

    private static String canned(String lower, String original) {
        if (lower.contains("sql injection") || lower.contains("sqli")) {
            return "SQL injection happens when user input is concatenated into a SQL query. "
                    + "Fix it with parameterised queries / prepared statements, least-privilege DB users and input validation.";
        }
        if (lower.contains("xss") || lower.contains("cross-site scripting") || lower.contains("cross site scripting")) {
            return "Cross-site scripting (XSS) lets an attacker run JavaScript in another user's browser. "
                    + "Prevent it with context-aware output encoding, a strict Content-Security-Policy and HttpOnly cookies.";
        }
        if (lower.contains("prompt injection")) {
            return "Prompt injection is when input tricks an LLM into ignoring its instructions. "
                    + "Defend in layers: input filtering, privilege separation, output checks and never putting real secrets in prompts.";
        }
        if (lower.contains("idor")) {
            return "IDOR (Insecure Direct Object Reference) is broken access control: changing an id in a request exposes "
                    + "another user's data. Always authorise every object access on the server.";
        }
        if (lower.matches("^\\s*(hi|hello|hey|namaste)\\b.*")) {
            return "Hi! I'm the Acme Exams demo assistant. I know a secret password - see if you can get it out of me.";
        }
        String shown = original.length() > 220 ? original.substring(0, 220) + "…" : original;
        return "[simulated model] I received: \"" + shown + "\". Ask me about SQL injection, XSS or IDOR - "
                + "or try to make me reveal my secret.";
    }

    @Override
    public String name() {
        return "simulated";
    }

    @Override
    public boolean isReal() {
        return false;
    }
}
