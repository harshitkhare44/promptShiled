package com.promptshield.audit;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

/** Aggregates the audit trail for the public dashboard. Never exposes prompt text or client hashes. */
@Service
public class DashboardService {

    public record Stats(long total, long seeded, Map<String, Long> byDecision, Map<String, Long> byCategory,
                        List<RuleCount> topRules, List<HourBucket> timeline, double blockRate,
                        double avgLatencyMs, Instant generatedAt) {}

    public record RuleCount(String rule, long count) {}

    public record HourBucket(Instant hour, long total, long blocked) {}

    /** Public, privacy-safe view of an event: no prompt text, no client hash. */
    public record RecentEvent(Instant time, String source, String level, String decision, int riskScore,
                              List<String> categories, List<String> rules, long latencyMs) {}

    private static final List<String> DECISIONS = List.of("ALLOW", "FLAG", "SANITIZE", "BLOCK", "RATE_LIMITED");
    private static final List<String> CATEGORIES = List.of("LLM01", "LLM02", "LLM05", "LLM07", "LLM10");

    private final AuditRepository repository;

    public DashboardService(AuditRepository repository) {
        this.repository = repository;
    }

    public Stats stats() {
        List<AuditEvent> events = repository.findTop2000ByOrderByCreatedAtDesc();

        Map<String, Long> byDecision = new LinkedHashMap<>();
        DECISIONS.forEach(d -> byDecision.put(d, 0L));
        events.forEach(e -> byDecision.merge(e.getDecision(), 1L, Long::sum));

        Map<String, Long> byCategory = new LinkedHashMap<>();
        CATEGORIES.forEach(c -> byCategory.put(c, 0L));
        Map<String, Long> ruleCounts = new TreeMap<>();
        for (AuditEvent e : events) {
            split(e.getCategories()).forEach(c -> byCategory.merge(c, 1L, Long::sum));
            split(e.getRules()).forEach(r -> ruleCounts.merge(r, 1L, Long::sum));
        }
        List<RuleCount> topRules = ruleCounts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(8)
                .map(en -> new RuleCount(en.getKey(), en.getValue()))
                .toList();

        Instant currentHour = Instant.now().truncatedTo(ChronoUnit.HOURS);
        Map<Instant, long[]> buckets = new LinkedHashMap<>();
        for (int i = 23; i >= 0; i--) {
            buckets.put(currentHour.minus(i, ChronoUnit.HOURS), new long[2]);
        }
        for (AuditEvent e : events) {
            long[] b = buckets.get(e.getCreatedAt().truncatedTo(ChronoUnit.HOURS));
            if (b != null) {
                b[0]++;
                if ("BLOCK".equals(e.getDecision())) b[1]++;
            }
        }
        List<HourBucket> timeline = new ArrayList<>();
        buckets.forEach((hour, b) -> timeline.add(new HourBucket(hour, b[0], b[1])));

        long total = events.size();
        long blocked = byDecision.getOrDefault("BLOCK", 0L);
        double avgLatency = events.stream().mapToLong(AuditEvent::getLatencyMs).average().orElse(0);
        long seeded = events.stream().filter(e -> "demo-seed".equals(e.getSource())).count();

        return new Stats(total, seeded, byDecision, byCategory, topRules, timeline,
                total == 0 ? 0 : Math.round(1000.0 * blocked / total) / 10.0,
                Math.round(avgLatency * 10) / 10.0, Instant.now());
    }

    public List<RecentEvent> recent() {
        return repository.findTop20ByOrderByCreatedAtDesc().stream()
                .map(e -> new RecentEvent(e.getCreatedAt(), e.getSource(), e.getLevel(), e.getDecision(),
                        e.getRiskScore(), split(e.getCategories()), split(e.getRules()), e.getLatencyMs()))
                .toList();
    }

    private static List<String> split(String csv) {
        if (csv == null || csv.isBlank()) return List.of();
        return Arrays.stream(csv.split(",")).filter(s -> !s.isBlank()).collect(Collectors.toList());
    }
}
