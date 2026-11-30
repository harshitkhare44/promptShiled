package com.promptshield.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.info.License;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI promptShieldOpenApi() {
        return new OpenAPI().info(new Info()
                .title("PromptShield - LLM Security Gateway API")
                .version("1.0.0")
                .description("Inspects prompts and responses for prompt injection, system prompt leakage, "
                        + "sensitive data and unsafe output. Mapped to the OWASP Top 10 for LLM Applications.")
                .license(new License().name("MIT")));
    }
}
