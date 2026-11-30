package com.promptshield.detection;

import java.text.Normalizer;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Canonicalises text before detection so that trivial obfuscation does not bypass the rules:
 * Unicode look-alikes (NFKC), zero-width / bidi characters, l33tspeak and s p a c e d letters.
 */
public final class TextNormalizer {

    private static final Pattern INVISIBLE =
            Pattern.compile("[\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u2064\\uFEFF\\u00AD]");
    private static final Pattern WHITESPACE = Pattern.compile("\\s+");
    /** Four or more single letters separated by one space / dot / dash, e.g. "i g n o r e". */
    private static final Pattern SPACED_LETTERS = Pattern.compile("(?<![a-z])(?:[a-z][ .\\-_*]){3,}[a-z](?![a-z])");
    private static final Pattern SEPARATORS = Pattern.compile("[ .\\-_*]");
    private static final Pattern NON_ALNUM = Pattern.compile("[^a-z0-9]");

    private TextNormalizer() {}

    /** NFKC + invisible-char removal + lower-case + whitespace collapse. Keeps the text readable. */
    public static String basic(String input) {
        if (input == null) return "";
        String s = Normalizer.normalize(input, Normalizer.Form.NFKC);
        s = INVISIBLE.matcher(s).replaceAll("");
        s = s.toLowerCase(Locale.ROOT);
        return WHITESPACE.matcher(s).replaceAll(" ").trim();
    }

    /** basic() + l33tspeak decoding + joining of spaced-out letters. */
    public static String aggressive(String input) {
        String s = deLeet(basic(input));
        Matcher m = SPACED_LETTERS.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(SEPARATORS.matcher(m.group()).replaceAll("")));
        }
        m.appendTail(sb);
        return WHITESPACE.matcher(sb.toString()).replaceAll(" ").trim();
    }

    /** Letters and digits only, l33t decoded. Used for "is this secret anywhere in here?" checks. */
    public static String squash(String input) {
        return NON_ALNUM.matcher(deLeet(basic(input))).replaceAll("");
    }

    /** Both views the rule engine should look at. */
    public static List<String> variants(String input) {
        String b = basic(input);
        String a = aggressive(input);
        return b.equals(a) ? List.of(b) : List.of(b, a);
    }

    static String deLeet(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            sb.append(switch (c) {
                case '0' -> 'o';
                case '1', '!', '|' -> 'i';
                case '3' -> 'e';
                case '4', '@' -> 'a';
                case '5', '$' -> 's';
                case '7' -> 't';
                default -> c;
            });
        }
        return sb.toString();
    }
}
