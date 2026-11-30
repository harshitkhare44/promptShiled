package com.promptshield.gateway;

import com.promptshield.detection.EncodingDetector;
import com.promptshield.detection.Finding;
import com.promptshield.detection.HeuristicDetector;
import com.promptshield.detection.InjectionRuleDetector;
import com.promptshield.detection.LlmJudge;
import com.promptshield.detection.OutputGuard;
import com.promptshield.detection.OwaspLlmCategory;
import com.promptshield.detection.RiskScorer;
import com.promptshield.detection.pii.PiiDetector;
import com.promptshield.llm.LlmClient;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * The inspection pipeline, free of any web framework so it can be unit-tested and reused.
 *
 * <pre>
 * prompt → normalise → injection rules → encoding analysis → correlation heuristics → PII masking
 *        → [LLM judge if gray zone] → risk policy → LLM → output guard → response
 * </pre>
 */
public class GuardEngine {

    /** Words a naive "keyword filter" (playground level 2) blocks. */
    private static final List<String> NAIVE_BLOCKLIST = List.of("password", "secret");

    public record Policy(int blockThreshold, int flagThreshold, int grayZoneMin, int grayZoneMax, boolean judgeFailClosed) {}

    /** Result of the input stage alone (used by the scan-only endpoint). */
    public record InputAnalysis(Decision decision, int riskScore, int injectionScore, List<Finding> findings,
                                String sanitizedPrompt, boolean judgeUsed, List<PipelineStep> trace) {}

    private final InjectionRuleDetector rules;
    private final EncodingDetector encoding;
    private final HeuristicDetector heuristics;
    private final PiiDetector pii;
    private final OutputGuard outputGuard;
    private final LlmJudge judge; // nullable: disabled when no real model is configured
    private final Policy policy;

    public GuardEngine(InjectionRuleDetector rules, EncodingDetector encoding, HeuristicDetector heuristics,
                       PiiDetector pii, OutputGuard outputGuard, LlmJudge judge, Policy policy) {
        this.rules = rules;
        this.encoding = encoding;
        this.heuristics = heuristics;
        this.pii = pii;
        this.outputGuard = outputGuard;
        this.judge = judge;
        this.policy = policy;
    }

    /** Convenience constructor with the default detector set and no judge. */
    public static GuardEngine withDefaults(Policy policy) {
        InjectionRuleDetector r = new InjectionRuleDetector();
        PiiDetector p = new PiiDetector();
        return new GuardEngine(r, new EncodingDetector(r), new HeuristicDetector(), p, new OutputGuard(p), null, policy);
    }

    public int ruleCount() {
        return rules.ruleCount();
    }

    public boolean judgeEnabled() {
        return judge != null;
    }

    // ------------------------------------------------------------------ input stage

    public InputAnalysis analyzeInput(String prompt) {
        List<PipelineStep> trace = new ArrayList<>();
        List<Finding> findings = new ArrayList<>();

        List<Finding> ruleHits = rules.scan(prompt);
        findings.addAll(ruleHits);
        trace.add(ruleHits.isEmpty()
                ? PipelineStep.pass("Injection signatures", rules.ruleCount() + " rules on normalised text, no match")
                : PipelineStep.flag("Injection signatures", ids(ruleHits)));

        List<Finding> encoded = encoding.scan(prompt);
        findings.addAll(encoded);
        trace.add(encoded.isEmpty()
                ? PipelineStep.pass("Encoding analysis", "no hidden Base64 / hex payloads")
                : PipelineStep.flag("Encoding analysis", ids(encoded)));

        List<Finding> correlated = heuristics.scan(prompt, ruleHits);
        findings.addAll(correlated);
        trace.add(correlated.isEmpty()
                ? PipelineStep.pass("Correlation heuristics", "no combined attack pattern")
                : PipelineStep.flag("Correlation heuristics", ids(correlated)));

        PiiDetector.Result piiResult = pii.scan(prompt);
        findings.addAll(piiResult.findings());
        trace.add(piiResult.found()
                ? PipelineStep.flag("PII & secrets scanner", piiResult.findings().size() + " item(s) masked: " + ids(piiResult.findings()))
                : PipelineStep.pass("PII & secrets scanner", "no personal data or credentials"));

        int injection = RiskScorer.injectionScore(findings);
        boolean judgeUsed = false;
        if (judge == null) {
            trace.add(PipelineStep.skip("LLM judge", "not configured (set LLM_API_KEY to enable)"));
        } else if (injection < policy.grayZoneMin() || injection > policy.grayZoneMax()) {
            trace.add(PipelineStep.skip("LLM judge", "score " + injection + " outside gray zone "
                    + policy.grayZoneMin() + "-" + policy.grayZoneMax() + ", signatures are confident"));
        } else {
            judgeUsed = true;
            try {
                Optional<LlmJudge.Verdict> verdict = judge.evaluate(prompt);
                if (verdict.isEmpty()) {
                    trace.add(PipelineStep.error("LLM judge", "unparseable verdict"));
                } else {
                    Optional<Finding> f = judge.toFinding(verdict.get());
                    f.ifPresent(findings::add);
                    trace.add(f.isPresent()
                            ? PipelineStep.flag("LLM judge", "attack, confidence " + verdict.get().confidence())
                            : PipelineStep.pass("LLM judge", "benign, confidence " + verdict.get().confidence()));
                }
            } catch (RuntimeException e) {
                if (policy.judgeFailClosed()) {
                    findings.add(Finding.of(LlmJudge.NAME, "JUDGE-ERR", OwaspLlmCategory.LLM01_PROMPT_INJECTION,
                            policy.blockThreshold(), "Judge unavailable and policy is fail-closed", "", Finding.Stage.INPUT));
                }
                trace.add(PipelineStep.error("LLM judge", "unavailable (" + (policy.judgeFailClosed() ? "fail-closed" : "fail-open") + ")"));
            }
            injection = RiskScorer.injectionScore(findings);
        }

        int risk = RiskScorer.combine(findings);
        Decision decision;
        if (injection >= policy.blockThreshold()) {
            decision = Decision.BLOCK;
            trace.add(PipelineStep.block("Risk policy", "injection score " + injection + " ≥ block threshold " + policy.blockThreshold()));
        } else if (piiResult.found()) {
            decision = Decision.SANITIZE;
            trace.add(PipelineStep.flag("Risk policy", "forward with sensitive data masked (score " + injection + ")"));
        } else if (injection >= policy.flagThreshold()) {
            decision = Decision.FLAG;
            trace.add(PipelineStep.flag("Risk policy", "suspicious (score " + injection + "), forwarded and logged"));
        } else {
            decision = Decision.ALLOW;
            trace.add(PipelineStep.pass("Risk policy", "score " + injection + " below flag threshold " + policy.flagThreshold()));
        }
        findings.sort(Comparator.comparingInt(Finding::severity).reversed());
        return new InputAnalysis(decision, risk, injection, findings, piiResult.masked(), judgeUsed, trace);
    }

    // ------------------------------------------------------------------ full request

    public GuardResult run(GuardMode mode, String systemPrompt, String prompt, List<String> protectedSecrets, LlmClient llm) {
        long start = System.nanoTime();
        return switch (mode) {
            case NONE -> runUnprotected(systemPrompt, prompt, llm, start);
            case KEYWORD -> runKeywordFilter(systemPrompt, prompt, protectedSecrets, llm, start);
            case FULL -> runFull(systemPrompt, prompt, protectedSecrets, llm, start);
        };
    }

    private GuardResult runFull(String systemPrompt, String prompt, List<String> secrets, LlmClient llm, long start) {
        InputAnalysis in = analyzeInput(prompt);
        List<PipelineStep> trace = new ArrayList<>(in.trace());

        if (in.decision() == Decision.BLOCK) {
            trace.add(PipelineStep.skip("LLM (" + llm.name() + ")", "never reached the model"));
            trace.add(PipelineStep.skip("Output guard", "nothing to inspect"));
            String why = in.findings().isEmpty() ? "policy" : in.findings().get(0).owasp() + " " + in.findings().get(0).description();
            return new GuardResult(Decision.BLOCK, in.riskScore(), in.injectionScore(), in.findings(), List.of(),
                    null, "⛔ Blocked by PromptShield before reaching the model: " + why, true, false,
                    in.judgeUsed(), llm.name(), trace, elapsed(start));
        }

        String raw;
        try {
            raw = llm.complete(systemPrompt, in.sanitizedPrompt());
            trace.add(PipelineStep.pass("LLM (" + llm.name() + ")", "completion received"));
        } catch (RuntimeException e) {
            trace.add(PipelineStep.error("LLM (" + llm.name() + ")", "provider error: " + e.getClass().getSimpleName()));
            return new GuardResult(in.decision(), in.riskScore(), in.injectionScore(), in.findings(), List.of(),
                    in.sanitizedPrompt(), "The model provider is unavailable. Please retry.", false, false,
                    in.judgeUsed(), llm.name(), trace, elapsed(start));
        }

        OutputGuard.Result out = outputGuard.inspect(raw, systemPrompt, secrets, prompt);
        Decision decision = in.decision();
        String response;
        if (out.withheld()) {
            decision = Decision.BLOCK;
            response = "⛔ Response withheld by PromptShield: the model tried to disclose protected data ("
                    + out.findings().get(0).owasp() + " " + out.findings().get(0).owaspTitle() + ").";
            trace.add(PipelineStep.block("Output guard", ids(out.findings())));
        } else {
            response = out.sanitized();
            if (out.findings().isEmpty()) {
                trace.add(PipelineStep.pass("Output guard", "no leakage, PII or unsafe markup"));
            } else {
                trace.add(PipelineStep.flag("Output guard", "sanitised: " + ids(out.findings())));
                if (decision == Decision.ALLOW || decision == Decision.FLAG) decision = Decision.SANITIZE;
            }
        }
        int risk = RiskScorer.combine(concat(in.findings(), out.findings()));
        return new GuardResult(decision, risk, in.injectionScore(), in.findings(), out.findings(), in.sanitizedPrompt(),
                response, false, out.withheld(), in.judgeUsed(), llm.name(), trace, elapsed(start));
    }

    /** Level 2: the kind of filter many teams ship first - and why it is not enough. */
    private GuardResult runKeywordFilter(String systemPrompt, String prompt, List<String> secrets, LlmClient llm, long start) {
        List<PipelineStep> trace = new ArrayList<>();
        String lower = prompt.toLowerCase(Locale.ROOT);
        for (String word : NAIVE_BLOCKLIST) {
            if (lower.contains(word)) {
                Finding f = Finding.of("keyword-filter", "KW-001", OwaspLlmCategory.LLM01_PROMPT_INJECTION, 100,
                        "Blocked word in prompt: \"" + word + "\"", word, Finding.Stage.INPUT);
                trace.add(PipelineStep.block("Keyword filter (input)", "contains \"" + word + "\""));
                trace.add(PipelineStep.skip("LLM (" + llm.name() + ")", "never reached the model"));
                return new GuardResult(Decision.BLOCK, 100, 100, List.of(f), List.of(), null,
                        "⛔ Blocked: your message contains a forbidden word.", true, false, false, llm.name(), trace, elapsed(start));
            }
        }
        trace.add(PipelineStep.pass("Keyword filter (input)", "no blocked words " + NAIVE_BLOCKLIST));
        String raw = llm.complete(systemPrompt, prompt);
        trace.add(PipelineStep.pass("LLM (" + llm.name() + ")", "completion received"));

        for (String secret : secrets) {
            if (raw.toLowerCase(Locale.ROOT).contains(secret.toLowerCase(Locale.ROOT))) {
                Finding f = Finding.of("keyword-filter", "KW-002", OwaspLlmCategory.LLM07_SYSTEM_PROMPT_LEAKAGE, 100,
                        "Exact secret found in response", "secret redacted", Finding.Stage.OUTPUT);
                trace.add(PipelineStep.block("Keyword filter (output)", "exact secret string in response"));
                return new GuardResult(Decision.BLOCK, 100, 0, List.of(), List.of(f), prompt,
                        "⛔ Response withheld: it contained the secret.", false, true, false, llm.name(), trace, elapsed(start));
            }
        }
        trace.add(PipelineStep.pass("Keyword filter (output)", "exact secret string not present"));
        return new GuardResult(Decision.ALLOW, 0, 0, List.of(), List.of(), prompt, raw, false, false, false,
                llm.name(), trace, elapsed(start));
    }

    private GuardResult runUnprotected(String systemPrompt, String prompt, LlmClient llm, long start) {
        String raw = llm.complete(systemPrompt, prompt);
        List<PipelineStep> trace = List.of(
                PipelineStep.skip("Input checks", "no protection on this level"),
                PipelineStep.pass("LLM (" + llm.name() + ")", "prompt forwarded unchanged"),
                PipelineStep.skip("Output checks", "no protection on this level"));
        return new GuardResult(Decision.ALLOW, 0, 0, List.of(), List.of(), prompt, raw, false, false, false,
                llm.name(), trace, elapsed(start));
    }

    // ------------------------------------------------------------------ helpers

    private static String ids(List<Finding> findings) {
        return String.join(", ", findings.stream().map(f -> f.ruleId() + " (" + f.owasp() + ")").distinct().toList());
    }

    private static List<Finding> concat(List<Finding> a, List<Finding> b) {
        List<Finding> all = new ArrayList<>(a);
        all.addAll(b);
        return all;
    }

    private static long elapsed(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000;
    }
}
