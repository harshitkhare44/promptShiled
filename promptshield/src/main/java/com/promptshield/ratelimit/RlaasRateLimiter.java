package com.promptshield.ratelimit;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Delegates rate limiting to an external Rate-Limiter-as-a-Service (e.g. a Redis-backed RLaaS),
 * so limits are shared across gateway replicas.
 *
 * Expected contract:
 * <pre>
 * POST {baseUrl}/api/v1/check   {"clientId":"...","resource":"promptshield"}
 * 200 → {"allowed":true,"remaining":12,"retryAfterSeconds":0}
 * </pre>
 * If the service is down the gateway falls back to its local token bucket rather than failing open.
 */
public class RlaasRateLimiter implements RateLimiter {

    private static final Pattern ALLOWED = Pattern.compile("\"allowed\"\\s*:\\s*(true|false)");
    private static final Pattern REMAINING = Pattern.compile("\"remaining\"\\s*:\\s*(\\d+)");
    private static final Pattern RETRY = Pattern.compile("\"retryAfterSeconds\"\\s*:\\s*(\\d+)");

    private final URI endpoint;
    private final RateLimiter fallback;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();

    public RlaasRateLimiter(String baseUrl, RateLimiter fallback) {
        this.endpoint = URI.create(baseUrl.replaceAll("/+$", "") + "/api/v1/check");
        this.fallback = fallback;
    }

    @Override
    public RateLimitResult tryAcquire(String clientId) {
        String body = "{\"clientId\":\"" + clientId.replaceAll("[^A-Za-z0-9:._-]", "") + "\",\"resource\":\"promptshield\"}";
        try {
            HttpRequest request = HttpRequest.newBuilder(endpoint)
                    .timeout(Duration.ofSeconds(2))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() / 100 != 2 && response.statusCode() != 429) return fallback.tryAcquire(clientId);
            Matcher a = ALLOWED.matcher(response.body());
            if (!a.find()) return fallback.tryAcquire(clientId);
            return new RateLimitResult(Boolean.parseBoolean(a.group(1)),
                    number(REMAINING, response.body()), number(RETRY, response.body()));
        } catch (Exception e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return fallback.tryAcquire(clientId);
        }
    }

    private static long number(Pattern p, String body) {
        Matcher m = p.matcher(body);
        return m.find() ? Long.parseLong(m.group(1)) : 0;
    }

    @Override
    public String name() {
        return "rlaas";
    }
}
