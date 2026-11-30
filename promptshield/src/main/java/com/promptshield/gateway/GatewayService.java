package com.promptshield.gateway;

import com.promptshield.api.dto.Dtos;
import com.promptshield.audit.AuditService;
import com.promptshield.detection.pii.PiiDetector;
import com.promptshield.llm.LlmClient;
import org.springframework.stereotype.Service;

import java.util.UUID;

/** Application service for the product API (/v1): run the engine, write the audit trail, shape the response. */
@Service
public class GatewayService {

    private final GuardEngine engine;
    private final LlmClient llm;
    private final AuditService audit;
    private final PiiDetector pii;

    public GatewayService(GuardEngine engine, LlmClient llm, AuditService audit, PiiDetector pii) {
        this.engine = engine;
        this.llm = llm;
        this.audit = audit;
        this.pii = pii;
    }

    public Dtos.ChatResponse chat(Dtos.ChatRequest request, String clientId, String source) {
        GuardResult r = engine.run(GuardMode.FULL, request.systemPrompt(), request.prompt(), request.secrets(), llm);
        audit.record(source, null, clientId, r, pii.scan(request.prompt()).masked());
        return new Dtos.ChatResponse(UUID.randomUUID().toString(), r.decision(), r.riskScore(), r.injectionScore(),
                r.response(), r.modelInput(), r.blockedAtInput(), r.responseWithheld(), r.judgeUsed(), r.model(),
                r.allFindings(), r.trace(), r.latencyMs());
    }

    public Dtos.ScanResponse scan(String prompt, String clientId, String source) {
        long start = System.nanoTime();
        GuardEngine.InputAnalysis a = engine.analyzeInput(prompt);
        long latency = (System.nanoTime() - start) / 1_000_000;
        audit.recordScan(source, clientId, a.decision(), a.riskScore(), a.findings(), a.sanitizedPrompt(), latency);
        return new Dtos.ScanResponse(UUID.randomUUID().toString(), a.decision(), a.riskScore(), a.injectionScore(),
                a.sanitizedPrompt(), a.judgeUsed(), a.findings(), a.trace(), latency);
    }

    public int ruleCount() {
        return engine.ruleCount();
    }

    public boolean judgeEnabled() {
        return engine.judgeEnabled();
    }

    public String modelName() {
        return llm.name();
    }
}
