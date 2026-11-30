package com.promptshield.config;

import com.promptshield.ratelimit.RateLimitInterceptor;
import com.promptshield.security.ApiKeyInterceptor;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;

@Configuration
public class WebConfig implements WebMvcConfigurer {

    private final ApiKeyInterceptor apiKeyInterceptor;
    private final RateLimitInterceptor rateLimitInterceptor;
    private final List<String> allowedOrigins;

    public WebConfig(ApiKeyInterceptor apiKeyInterceptor, RateLimitInterceptor rateLimitInterceptor,
                     PromptShieldProperties props) {
        this.apiKeyInterceptor = apiKeyInterceptor;
        this.rateLimitInterceptor = rateLimitInterceptor;
        this.allowedOrigins = props.security().allowedOriginList();
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        // Authenticate first so unauthenticated callers cannot drain another client's budget.
        registry.addInterceptor(apiKeyInterceptor).addPathPatterns("/v1/**").order(1);
        registry.addInterceptor(rateLimitInterceptor).addPathPatterns("/v1/**", "/api/demo/**").order(2);
    }

    /** CORS is closed by default (same-origin UI). Set ALLOWED_ORIGINS when the UI is hosted elsewhere, e.g. Vercel. */
    @Override
    public void addCorsMappings(CorsRegistry registry) {
        if (allowedOrigins.isEmpty()) return;
        registry.addMapping("/api/**")
                .allowedOrigins(allowedOrigins.toArray(String[]::new))
                .allowedMethods("GET", "POST", "OPTIONS")
                .allowedHeaders("Content-Type", "X-Api-Key")
                .maxAge(3600);
        registry.addMapping("/v1/**")
                .allowedOrigins(allowedOrigins.toArray(String[]::new))
                .allowedMethods("GET", "POST", "OPTIONS")
                .allowedHeaders("Content-Type", "X-Api-Key")
                .maxAge(3600);
    }
}
