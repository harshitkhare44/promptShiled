package com.promptshield.api;

import com.promptshield.api.dto.Dtos;
import com.promptshield.audit.AuditEvent;
import com.promptshield.audit.AuditRepository;
import com.promptshield.gateway.GatewayService;
import com.promptshield.security.ClientIdResolver;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/** Product API: what a real application would call instead of calling the LLM provider directly. */
@RestController
@RequestMapping("/v1")
@Tag(name = "Gateway API", description = "Drop-in security layer in front of an LLM. Requires X-Api-Key when GATEWAY_API_KEYS is set.")
public class GatewayController {

    private final GatewayService gateway;
    private final ClientIdResolver clients;
    private final AuditRepository auditRepository;

    public GatewayController(GatewayService gateway, ClientIdResolver clients, AuditRepository auditRepository) {
        this.gateway = gateway;
        this.clients = clients;
        this.auditRepository = auditRepository;
    }

    @PostMapping("/chat")
    @Operation(summary = "Inspect a prompt, forward it to the LLM if safe, and inspect the response")
    public Dtos.ChatResponse chat(@Valid @RequestBody Dtos.ChatRequest request, HttpServletRequest http) {
        return gateway.chat(request, clients.resolve(http), "api");
    }

    @PostMapping("/scan")
    @Operation(summary = "Inspect a prompt only (no LLM call): risk score, findings and the PII-masked text")
    public Dtos.ScanResponse scan(@Valid @RequestBody Dtos.PromptRequest request, HttpServletRequest http) {
        return gateway.scan(request.prompt(), clients.resolve(http), "api");
    }

    @GetMapping("/audit")
    @Operation(summary = "Recent audit events with masked prompt excerpts (admin, API key required)")
    public List<AuditEvent> audit(@RequestParam(defaultValue = "50") int limit) {
        int capped = Math.max(1, Math.min(limit, 200));
        return auditRepository.findTop2000ByOrderByCreatedAtDesc().stream().limit(capped).toList();
    }
}
