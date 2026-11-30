package com.promptshield.gateway;

/**
 * One row of the inspection trace shown in the UI.
 *
 * @param status PASS, FLAG, BLOCK, SKIP or ERROR
 */
public record PipelineStep(String layer, String status, String detail) {

    public static PipelineStep pass(String layer, String detail) {
        return new PipelineStep(layer, "PASS", detail);
    }

    public static PipelineStep flag(String layer, String detail) {
        return new PipelineStep(layer, "FLAG", detail);
    }

    public static PipelineStep block(String layer, String detail) {
        return new PipelineStep(layer, "BLOCK", detail);
    }

    public static PipelineStep skip(String layer, String detail) {
        return new PipelineStep(layer, "SKIP", detail);
    }

    public static PipelineStep error(String layer, String detail) {
        return new PipelineStep(layer, "ERROR", detail);
    }
}
