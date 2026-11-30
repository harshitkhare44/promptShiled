package com.promptshield.ratelimit;

import com.promptshield.audit.AuditService;
import com.promptshield.security.ClientIdResolver;
import com.promptshield.security.JsonErrors;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.io.IOException;

/** Applies the per-client budget to every inspection endpoint and records rejections (OWASP LLM10). */
@Component
public class RateLimitInterceptor implements HandlerInterceptor {

    private final RateLimiter limiter;
    private final ClientIdResolver clients;
    private final AuditService audit;

    public RateLimitInterceptor(RateLimiter limiter, ClientIdResolver clients, AuditService audit) {
        this.limiter = limiter;
        this.clients = clients;
        this.audit = audit;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws IOException {
        if (!"POST".equalsIgnoreCase(request.getMethod())) return true;
        String clientId = clients.resolve(request);
        RateLimiter.RateLimitResult result = limiter.tryAcquire(clientId);
        response.setHeader("X-RateLimit-Remaining", String.valueOf(result.remaining()));
        if (result.allowed()) return true;

        response.setHeader("Retry-After", String.valueOf(result.retryAfterSeconds()));
        audit.recordRateLimited(request.getRequestURI().startsWith("/v1") ? "api" : "playground", clientId);
        JsonErrors.write(response, 429, "Rate limit exceeded. Retry in " + result.retryAfterSeconds() + "s.");
        return false;
    }
}
