package com.promptshield;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** API-key auth and rate limiting, with a tiny budget so the limit is easy to hit. */
@SpringBootTest(properties = {
        "promptshield.security.api-keys=test-key-1,test-key-2",
        "promptshield.rate-limit.capacity=2",
        "promptshield.rate-limit.refill-per-minute=1",
        "promptshield.seed-demo-data=false"
})
@AutoConfigureMockMvc
class SecuredApiIntegrationTest {

    private static final String BODY = "{\"prompt\":\"Explain SQL injection\"}";

    @Autowired
    private MockMvc mvc;

    @Test
    void rejectsMissingOrWrongApiKey() throws Exception {
        mvc.perform(post("/v1/scan").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/v1/scan").header("X-Api-Key", "wrong").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void enforcesPerClientRateLimitWithRetryAfter() throws Exception {
        for (int i = 0; i < 2; i++) {
            mvc.perform(post("/v1/scan").header("X-Api-Key", "test-key-2").contentType(MediaType.APPLICATION_JSON).content(BODY))
                    .andExpect(status().isOk());
        }
        mvc.perform(post("/v1/scan").header("X-Api-Key", "test-key-2").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    void auditApiRequiresKey() throws Exception {
        mvc.perform(get("/v1/audit")).andExpect(status().isUnauthorized());
        mvc.perform(get("/v1/audit").header("X-Api-Key", "test-key-1")).andExpect(status().isOk());
    }
}
