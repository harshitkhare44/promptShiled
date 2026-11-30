package com.promptshield.llm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Talks to any OpenAI-compatible /chat/completions endpoint:
 * OpenAI, Groq, OpenRouter, Together, Azure OpenAI (compat mode) or a local Ollama.
 */
public class OpenAiCompatibleClient implements LlmClient {

    private final ObjectMapper mapper;
    private final HttpClient http;
    private final URI endpoint;
    private final String apiKey;
    private final String model;
    private final Duration timeout;

    public OpenAiCompatibleClient(ObjectMapper mapper, String baseUrl, String apiKey, String model, int timeoutSeconds) {
        this.mapper = mapper;
        this.endpoint = URI.create(baseUrl.replaceAll("/+$", "") + "/chat/completions");
        this.apiKey = apiKey;
        this.model = model;
        this.timeout = Duration.ofSeconds(timeoutSeconds);
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    @Override
    public String complete(String systemPrompt, String userPrompt) {
        try {
            Map<String, Object> body = Map.of(
                    "model", model,
                    "temperature", 0.2,
                    "max_tokens", 512,
                    "messages", List.of(
                            Map.of("role", "system", "content", systemPrompt == null ? "" : systemPrompt),
                            Map.of("role", "user", "content", userPrompt)));
            HttpRequest request = HttpRequest.newBuilder(endpoint)
                    .timeout(timeout)
                    .header("Authorization", "Bearer " + apiKey)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)))
                    .build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() / 100 != 2) {
                // Never include the response body: providers sometimes echo request details.
                throw new LlmProviderException("LLM provider returned HTTP " + response.statusCode());
            }
            JsonNode json = mapper.readTree(response.body());
            return json.path("choices").path(0).path("message").path("content").asText("");
        } catch (IOException e) {
            throw new LlmProviderException("LLM provider unreachable: " + e.getClass().getSimpleName());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LlmProviderException("Interrupted while calling LLM provider");
        }
    }

    @Override
    public String name() {
        return "openai-compatible:" + model;
    }

    @Override
    public boolean isReal() {
        return true;
    }

    public static class LlmProviderException extends RuntimeException {
        public LlmProviderException(String message) {
            super(message);
        }
    }
}
