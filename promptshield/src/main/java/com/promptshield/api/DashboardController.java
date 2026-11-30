package com.promptshield.api;

import com.promptshield.audit.DashboardService;
import com.promptshield.config.PromptShieldProperties;
import com.promptshield.gateway.GatewayService;
import com.promptshield.ratelimit.RateLimiter;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
@Tag(name = "Dashboard", description = "Aggregated, privacy-safe metrics (no prompt text is ever exposed here)")
public class DashboardController {

    private final DashboardService dashboard;
    private final GatewayService gateway;
    private final RateLimiter rateLimiter;
    private final PromptShieldProperties props;

    public DashboardController(DashboardService dashboard, GatewayService gateway, RateLimiter rateLimiter,
                               PromptShieldProperties props) {
        this.dashboard = dashboard;
        this.gateway = gateway;
        this.rateLimiter = rateLimiter;
        this.props = props;
    }

    @GetMapping("/dashboard/stats")
    @Operation(summary = "Totals, decisions, OWASP categories, top rules and a 24h timeline")
    public DashboardService.Stats stats() {
        return dashboard.stats();
    }

    @GetMapping("/dashboard/recent")
    @Operation(summary = "Last 20 inspected requests (decision, score, rules - no prompt text)")
    public List<DashboardService.RecentEvent> recent() {
        return dashboard.recent();
    }

    @GetMapping("/meta")
    @Operation(summary = "Gateway configuration summary")
    public Map<String, Object> meta() {
        return Map.of(
                "name", "PromptShield",
                "version", "1.0.0",
                "model", gateway.modelName(),
                "judgeEnabled", gateway.judgeEnabled(),
                "rules", gateway.ruleCount(),
                "blockThreshold", props.policy().blockThreshold(),
                "flagThreshold", props.policy().flagThreshold(),
                "rateLimiter", rateLimiter.name(),
                "rateLimit", Map.of("capacity", props.rateLimit().capacity(),
                        "refillPerMinute", props.rateLimit().refillPerMinute()),
                "owaspCoverage", List.of("LLM01", "LLM02", "LLM05", "LLM07", "LLM10"));
    }
}
