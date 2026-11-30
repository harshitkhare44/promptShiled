package com.promptshield.detection;

import java.util.Collection;

/**
 * Combines independent signals with a "noisy-OR": score = 1 - Π(1 - s_i).
 * One strong signal dominates, several weak signals add up, and the result never exceeds 100.
 * Example: 40 (password) + 30 (spell) + 80 (correlated bypass) → 1 - 0.6·0.7·0.2 = 92.
 */
public final class RiskScorer {

    private RiskScorer() {}

    public static int combine(Collection<Finding> findings) {
        double safe = 1.0;
        for (Finding f : findings) {
            safe *= 1.0 - (f.severity() / 100.0);
        }
        return (int) Math.round(100 * (1 - safe));
    }

    /** Injection risk ignores PII: PII is fixed by masking, so it should not cause a block. */
    public static int injectionScore(Collection<Finding> findings) {
        return combine(findings.stream().filter(f -> !f.isPii()).toList());
    }
}
