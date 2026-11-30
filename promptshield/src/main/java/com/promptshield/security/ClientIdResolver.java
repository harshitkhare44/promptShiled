package com.promptshield.security;

import com.promptshield.config.PromptShieldProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

/**
 * Identifies the caller for rate limiting and auditing.
 * X-Forwarded-For is only trusted when explicitly enabled (i.e. when running behind a known proxy such as
 * Render / Railway / a load balancer) - otherwise any client could spoof it to dodge the rate limiter.
 */
@Component
public class ClientIdResolver {

    public static final String ATTRIBUTE = "promptshield.clientId";
    public static final String API_KEY_HEADER = "X-Api-Key";

    private final boolean trustForwardedFor;

    public ClientIdResolver(PromptShieldProperties props) {
        this.trustForwardedFor = props.rateLimit().trustForwardedFor();
    }

    public String resolve(HttpServletRequest request) {
        Object cached = request.getAttribute(ATTRIBUTE);
        if (cached instanceof String s) return s;

        String id;
        String apiKey = request.getHeader(API_KEY_HEADER);
        if (apiKey != null && !apiKey.isBlank()) {
            id = "key:" + Integer.toHexString(apiKey.hashCode());
        } else {
            String forwarded = trustForwardedFor ? request.getHeader("X-Forwarded-For") : null;
            String ip = (forwarded != null && !forwarded.isBlank()) ? forwarded.split(",")[0].trim() : request.getRemoteAddr();
            id = "ip:" + ip;
        }
        request.setAttribute(ATTRIBUTE, id);
        return id;
    }
}
