package com.promptshield.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.promptshield.detection.EncodingDetector;
import com.promptshield.detection.HeuristicDetector;
import com.promptshield.detection.InjectionRuleDetector;
import com.promptshield.detection.LlmJudge;
import com.promptshield.detection.OutputGuard;
import com.promptshield.detection.pii.PiiDetector;
import com.promptshield.gateway.GuardEngine;
import com.promptshield.llm.LlmClient;
import com.promptshield.llm.OpenAiCompatibleClient;
import com.promptshield.llm.SimulatedLlmClient;
import com.promptshield.ratelimit.RateLimiter;
import com.promptshield.ratelimit.RlaasRateLimiter;
import com.promptshield.ratelimit.TokenBucketRateLimiter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the framework-free engine into Spring. The engine itself has no Spring dependency,
 * so it is unit-tested in isolation and could be embedded in any JVM service.
 */
@Configuration
public class EngineConfig {

    private static final Logger log = LoggerFactory.getLogger(EngineConfig.class);

    @Bean
    public LlmClient llmClient(PromptShieldProperties props, ObjectMapper mapper) {
        PromptShieldProperties.Llm llm = props.llm();
        if (llm.configured()) {
            log.info("LLM provider configured: {} @ {}", llm.model(), llm.baseUrl());
            return new OpenAiCompatibleClient(mapper, llm.baseUrl(), llm.apiKey(), llm.model(), llm.timeoutSeconds());
        }
        log.info("No LLM_API_KEY set - using the simulated model (demo mode, zero cost)");
        return new SimulatedLlmClient();
    }

    @Bean
    public PiiDetector piiDetector() {
        return new PiiDetector();
    }

    @Bean
    public InjectionRuleDetector injectionRuleDetector() {
        return new InjectionRuleDetector();
    }

    @Bean
    public GuardEngine guardEngine(PromptShieldProperties props, LlmClient llmClient,
                                   InjectionRuleDetector rules, PiiDetector pii) {
        PromptShieldProperties.Judge j = props.judge();
        LlmJudge judge = (j.enabled() && llmClient.isReal()) ? new LlmJudge(llmClient) : null;
        GuardEngine.Policy policy = new GuardEngine.Policy(
                props.policy().blockThreshold(), props.policy().flagThreshold(),
                j.grayZoneMin(), j.grayZoneMax(), j.failClosed());
        log.info("Guard engine ready: {} rules, LLM judge {}", rules.ruleCount(), judge != null ? "ON" : "OFF");
        return new GuardEngine(rules, new EncodingDetector(rules), new HeuristicDetector(), pii,
                new OutputGuard(pii), judge, policy);
    }

    @Bean
    public RateLimiter rateLimiter(PromptShieldProperties props) {
        PromptShieldProperties.RateLimit rl = props.rateLimit();
        RateLimiter local = new TokenBucketRateLimiter(rl.capacity(), rl.refillPerMinute());
        if ("rlaas".equalsIgnoreCase(rl.mode()) && rl.rlaasUrl() != null && !rl.rlaasUrl().isBlank()) {
            log.info("Rate limiting delegated to RLaaS at {}", rl.rlaasUrl());
            return new RlaasRateLimiter(rl.rlaasUrl(), local);
        }
        return local;
    }
}
