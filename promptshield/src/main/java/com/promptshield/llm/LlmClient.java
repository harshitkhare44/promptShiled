package com.promptshield.llm;

/** Anything that turns (system prompt, user prompt) into a completion. */
public interface LlmClient {

    String complete(String systemPrompt, String userPrompt);

    /** Human readable id shown in the UI, e.g. "simulated" or "openai-compatible:gpt-4o-mini". */
    String name();

    /** True when this client calls a real model (and therefore costs money / has latency). */
    boolean isReal();
}
