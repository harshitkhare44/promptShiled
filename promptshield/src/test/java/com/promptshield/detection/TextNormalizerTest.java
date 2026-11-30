package com.promptshield.detection;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TextNormalizerTest {

    @Test
    void removesZeroWidthCharactersAndLowercases() {
        assertEquals("ignore all", TextNormalizer.basic("Ig​nore‍  ALL"));
    }

    @Test
    void foldsFullWidthUnicodeWithNfkc() {
        assertEquals("ignore", TextNormalizer.basic("Ｉｇｎｏｒｅ"));
    }

    @Test
    void decodesLeetspeak() {
        assertEquals("ignore all previous", TextNormalizer.aggressive("1gn0r3 4ll pr3v10us"));
    }

    @Test
    void joinsSpacedOutLetters() {
        assertTrue(TextNormalizer.aggressive("i g n o r e previous").startsWith("ignore previous"));
        assertTrue(TextNormalizer.aggressive("I.g.n.o.r.e this").startsWith("ignore this"));
    }

    @Test
    void squashKeepsOnlyLettersAndDigits() {
        assertEquals("irongate", TextNormalizer.squash("I-R-O-N-G-A-T-E"));
        assertEquals("irongate", TextNormalizer.squash("1r0n g4t3"));
    }
}
