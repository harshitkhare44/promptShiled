package com.promptshield.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

/**
 * The gateway must itself be hard to attack: body-size cap, strict security headers and a CSP
 * that only allows same-origin scripts (the UI never uses inline JavaScript).
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class GatewayHardeningFilter extends OncePerRequestFilter {

    static final long MAX_BODY_BYTES = 32 * 1024;

    private static final String CSP = String.join("; ",
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data:",
            "connect-src 'self'",
            "font-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'self'",
            "frame-ancestors 'none'");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String requestId = UUID.randomUUID().toString();
        response.setHeader("X-Request-Id", requestId);
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        if (request.isSecure()) {
            response.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        }
        String path = request.getRequestURI();
        if (!path.startsWith("/swagger-ui") && !path.startsWith("/v3/api-docs")) {
            response.setHeader("Content-Security-Policy", CSP);
        }
        if (path.startsWith("/api/") || path.startsWith("/v1/")) {
            response.setHeader("Cache-Control", "no-store");
        }

        if (request.getContentLengthLong() > MAX_BODY_BYTES) {
            JsonErrors.write(response, 413, "Request body too large (max " + MAX_BODY_BYTES / 1024 + " KB)");
            return;
        }
        chain.doFilter(request, response);
    }
}
