package com.promptshield.audit;

import com.promptshield.config.PromptShieldProperties;
import com.promptshield.detection.Finding;
import com.promptshield.gateway.Decision;
import com.promptshield.gateway.GuardResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;

/** Writes the audit trail. Audit failures are logged but never break the request path. */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);
    private static final Duration RETENTION = Duration.ofDays(7);

    private final AuditRepository repository;
    private final String salt;

    public AuditService(AuditRepository repository, PromptShieldProperties props) {
        this.repository = repository;
        this.salt = props.security().auditSalt() == null ? "" : props.security().auditSalt();
    }

    public void record(String source, String level, String clientId, GuardResult result, String maskedPrompt) {
        List<Finding> all = result.allFindings();
        save(new AuditEvent(Instant.now(), source, level, hash(clientId), result.decision().name(), result.riskScore(),
                join(all.stream().map(Finding::owasp).distinct().toList(), 120),
                join(all.stream().map(Finding::ruleId).distinct().toList(), 255),
                excerpt(maskedPrompt), result.blockedAtInput(), result.responseWithheld(), result.latencyMs()));
    }

    public void recordScan(String source, String clientId, Decision decision, int risk, List<Finding> findings,
                           String maskedPrompt, long latencyMs) {
        save(new AuditEvent(Instant.now(), source, null, hash(clientId), decision.name(), risk,
                join(findings.stream().map(Finding::owasp).distinct().toList(), 120),
                join(findings.stream().map(Finding::ruleId).distinct().toList(), 255),
                excerpt(maskedPrompt), decision == Decision.BLOCK, false, latencyMs));
    }

    public void recordRateLimited(String source, String clientId) {
        save(new AuditEvent(Instant.now(), source, null, hash(clientId), Decision.RATE_LIMITED.name(), 0,
                "LLM10", "RATE-LIMIT", null, true, false, 0));
    }

    @Scheduled(fixedDelayString = "PT1H", initialDelayString = "PT1H")
    public void purgeExpired() {
        int removed = repository.deleteOlderThan(Instant.now().minus(RETENTION));
        if (removed > 0) log.info("Audit retention: removed {} events older than {}", removed, RETENTION);
    }

    private void save(AuditEvent event) {
        try {
            repository.save(event);
        } catch (RuntimeException e) {
            log.warn("Failed to write audit event: {}", e.getClass().getSimpleName());
        }
    }

    String hash(String clientId) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest((salt + "|" + clientId).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest).substring(0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String excerpt(String masked) {
        if (masked == null) return null;
        String oneLine = masked.replaceAll("\\s+", " ").trim();
        return oneLine.length() <= 160 ? oneLine : oneLine.substring(0, 160) + "…";
    }

    private static String join(List<String> values, int max) {
        String s = String.join(",", values);
        return s.length() <= max ? s : s.substring(0, max);
    }
}
