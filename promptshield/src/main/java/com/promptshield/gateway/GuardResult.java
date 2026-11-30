package com.promptshield.gateway;

import com.promptshield.detection.Finding;

import java.util.List;

/**
 * Everything the gateway decided about one request.
 *
 * @param modelInput what was actually sent to the LLM (masked), or null if the model was never called
 */
public record GuardResult(
        Decision decision,
        int riskScore,
        int injectionScore,
        List<Finding> inputFindings,
        List<Finding> outputFindings,
        String modelInput,
        String response,
        boolean blockedAtInput,
        boolean responseWithheld,
        boolean judgeUsed,
        String model,
        List<PipelineStep> trace,
        long latencyMs) {

    public List<Finding> allFindings() {
        return java.util.stream.Stream.concat(inputFindings.stream(), outputFindings.stream()).toList();
    }
}
