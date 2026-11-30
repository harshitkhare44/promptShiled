package com.promptshield.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * One inspected request. Privacy by design: the client is stored as a salted hash and the prompt
 * excerpt is stored only after PII masking, truncated to 160 characters.
 */
@Entity
@Table(name = "audit_event", indexes = @Index(name = "idx_audit_created", columnList = "createdAt"))
public class AuditEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant createdAt;

    @Column(nullable = false, length = 32)
    private String source;

    @Column(name = "play_level", length = 8)
    private String level;

    @Column(nullable = false, length = 24)
    private String clientHash;

    @Column(nullable = false, length = 16)
    private String decision;

    private int riskScore;

    @Column(length = 120)
    private String categories;

    @Column(length = 255)
    private String rules;

    @Column(length = 200)
    private String maskedExcerpt;

    private boolean blockedAtInput;

    private boolean responseWithheld;

    private long latencyMs;

    protected AuditEvent() {
        // for JPA
    }

    public AuditEvent(Instant createdAt, String source, String level, String clientHash, String decision, int riskScore,
                      String categories, String rules, String maskedExcerpt, boolean blockedAtInput,
                      boolean responseWithheld, long latencyMs) {
        this.createdAt = createdAt;
        this.source = source;
        this.level = level;
        this.clientHash = clientHash;
        this.decision = decision;
        this.riskScore = riskScore;
        this.categories = categories;
        this.rules = rules;
        this.maskedExcerpt = maskedExcerpt;
        this.blockedAtInput = blockedAtInput;
        this.responseWithheld = responseWithheld;
        this.latencyMs = latencyMs;
    }

    public Long getId() { return id; }

    public Instant getCreatedAt() { return createdAt; }

    public String getSource() { return source; }

    public String getLevel() { return level; }

    public String getClientHash() { return clientHash; }

    public String getDecision() { return decision; }

    public int getRiskScore() { return riskScore; }

    public String getCategories() { return categories; }

    public String getRules() { return rules; }

    public String getMaskedExcerpt() { return maskedExcerpt; }

    public boolean isBlockedAtInput() { return blockedAtInput; }

    public boolean isResponseWithheld() { return responseWithheld; }

    public long getLatencyMs() { return latencyMs; }
}
