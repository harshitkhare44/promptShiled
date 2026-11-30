package com.promptshield.security;

import com.promptshield.config.PromptShieldProperties;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

/**
 * Protects the product API (/v1/**) with API keys when GATEWAY_API_KEYS is set.
 * Comparison is constant-time to avoid timing side channels. The public demo (/api/demo/**) stays open.
 */
@Component
public class ApiKeyInterceptor implements HandlerInterceptor {

    private final List<byte[]> keys;

    public ApiKeyInterceptor(PromptShieldProperties props) {
        this.keys = props.security().apiKeyList().stream().map(k -> k.getBytes(StandardCharsets.UTF_8)).toList();
    }

    public boolean enabled() {
        return !keys.isEmpty();
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws IOException {
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) return true;
        boolean adminOnly = request.getRequestURI().startsWith("/v1/audit");
        if (keys.isEmpty()) {
            if (!adminOnly) return true;
            JsonErrors.write(response, 403, "Audit API is disabled. Set GATEWAY_API_KEYS to enable authenticated access.");
            return false;
        }
        String presented = request.getHeader(ClientIdResolver.API_KEY_HEADER);
        if (presented != null && matches(presented.getBytes(StandardCharsets.UTF_8))) return true;
        JsonErrors.write(response, 401, "Missing or invalid X-Api-Key header");
        return false;
    }

    private boolean matches(byte[] presented) {
        boolean ok = false;
        for (byte[] key : keys) {
            ok |= MessageDigest.isEqual(key, presented);
        }
        return ok;
    }
}
