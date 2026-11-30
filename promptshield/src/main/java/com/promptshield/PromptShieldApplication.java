package com.promptshield;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * PromptShield - an LLM security gateway.
 * Sits between users and an LLM, inspects every prompt and every response,
 * and blocks prompt injection, system prompt leakage and sensitive data exposure.
 */
@SpringBootApplication
@EnableScheduling
@ConfigurationPropertiesScan
public class PromptShieldApplication {
    public static void main(String[] args) {
        SpringApplication.run(PromptShieldApplication.class, args);
    }
}
