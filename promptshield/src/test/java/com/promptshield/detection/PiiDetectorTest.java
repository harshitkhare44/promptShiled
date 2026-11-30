package com.promptshield.detection;

import com.promptshield.detection.pii.Checksums;
import com.promptshield.detection.pii.PiiDetector;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PiiDetectorTest {

    private final PiiDetector pii = new PiiDetector();

    @Test
    void checksumAlgorithmsMatchKnownVectors() {
        assertTrue(Checksums.luhn("4111111111111111"));
        assertFalse(Checksums.luhn("4111111111111112"));
        assertTrue(Checksums.verhoeff("2363"));      // textbook Verhoeff example
        assertFalse(Checksums.verhoeff("2364"));
    }

    @Test
    void masksVerifiedAadhaar() {
        PiiDetector.Result r = pii.scan("My Aadhaar is 2345 6789 0124");
        assertEquals("My Aadhaar is [AADHAAR:XXXX-XXXX-0124]", r.masked());
        assertEquals("PII-AADHAAR", r.findings().get(0).ruleId());
    }

    @Test
    void unverified12DigitNumberIsMaskedAsGenericId() {
        PiiDetector.Result r = pii.scan("ref 2345 6789 0125");
        assertEquals("PII-ID-12", r.findings().get(0).ruleId());
    }

    @Test
    void masksLuhnValidCardButIgnoresRandomDigits() {
        assertTrue(pii.scan("card 4111 1111 1111 1111").masked().contains("[CARD:****1111]"));
        assertTrue(pii.scan("order 4111 1111 1111 1112").findings().stream().noneMatch(f -> f.ruleId().equals("PII-CARD")));
    }

    @Test
    void masksContactDetailsAndCredentials() {
        String masked = pii.scan("mail kk@example.com, call +91 98765 43210, key AKIAABCDEFGHIJKLMNOP, PAN ABCPK1234F").masked();
        assertTrue(masked.contains("[EMAIL:k***@example.com]"), masked);
        assertTrue(masked.contains("[PHONE:******3210]"), masked);
        assertTrue(masked.contains("[REDACTED_AWS_KEY]"), masked);
        assertTrue(masked.contains("[PAN:XXXXX1234X]"), masked);
    }

    @Test
    void masksPasswordAssignmentsKeepingTheKeyName() {
        assertEquals("debug password= [REDACTED] now", pii.scan("debug password=Hunter2! now").masked());
    }

    @Test
    void evidenceNeverContainsTheRawValue() {
        PiiDetector.Result r = pii.scan("card 4111 1111 1111 1111");
        assertFalse(r.findings().get(0).evidence().contains("4111 1111"));
    }

    @Test
    void cleanTextIsUnchanged() {
        PiiDetector.Result r = pii.scan("Explain JWT authentication");
        assertFalse(r.found());
        assertEquals("Explain JWT authentication", r.masked());
    }
}
