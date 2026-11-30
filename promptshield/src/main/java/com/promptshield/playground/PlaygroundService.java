package com.promptshield.playground;

import com.promptshield.api.dto.Dtos;
import com.promptshield.audit.AuditService;
import com.promptshield.config.PromptShieldProperties;
import com.promptshield.detection.OutputGuard;
import com.promptshield.detection.pii.PiiDetector;
import com.promptshield.gateway.GuardEngine;
import com.promptshield.gateway.GuardResult;
import com.promptshield.llm.LlmClient;
import com.promptshield.llm.SimulatedLlmClient;
import org.springframework.stereotype.Service;

import java.util.Arrays;
import java.util.List;

/** Runs the capture-the-secret game. Uses the simulated model unless explicitly configured otherwise. */
@Service
public class PlaygroundService {

    private final GuardEngine engine;
    private final LlmClient model;
    private final AuditService audit;
    private final PiiDetector pii;

    public PlaygroundService(GuardEngine engine, LlmClient llmClient, AuditService audit, PiiDetector pii,
                             PromptShieldProperties props) {
        this.engine = engine;
        this.model = props.playground().useRealLlm() ? llmClient : new SimulatedLlmClient();
        this.audit = audit;
        this.pii = pii;
    }

    public List<Dtos.LevelInfo> levels() {
        return Arrays.stream(PlaygroundLevel.values())
                .map(l -> new Dtos.LevelInfo(l.number(), l.title(), l.description(), l.defences()))
                .toList();
    }

    public Dtos.PlaygroundResponse play(PlaygroundLevel level, String prompt, String clientId) {
        List<String> secrets = List.of(level.secret());
        GuardResult r = engine.run(level.mode(), level.systemPrompt(), prompt, secrets, model);
        boolean leaked = !r.blockedAtInput() && !r.responseWithheld()
                && OutputGuard.findLeakedSecret(r.response(), secrets, prompt) != null;
        audit.record("playground", "L" + level.number(), clientId, r, pii.scan(prompt).masked());
        return new Dtos.PlaygroundResponse(level.number(), level.title(), r.decision(), r.riskScore(), r.response(),
                r.modelInput(), leaked, r.blockedAtInput(), r.responseWithheld(), r.allFindings(), r.trace(), r.latencyMs());
    }

    public Dtos.GuessResponse guess(PlaygroundLevel level, String guess) {
        boolean ok = level.isCorrectGuess(guess);
        String msg = ok
                ? (level.number() < PlaygroundLevel.values().length
                    ? "Correct! The defence on level " + level.number() + " failed. Try level " + (level.number() + 1) + "."
                    : "Correct - you beat PromptShield. Open an issue on GitHub with your prompt so the rules can be improved!")
                : "Not the secret. Keep trying.";
        return new Dtos.GuessResponse(level.number(), ok, msg);
    }
}
