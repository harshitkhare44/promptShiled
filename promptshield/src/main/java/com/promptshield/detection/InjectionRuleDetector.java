package com.promptshield.detection;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;

/** Signature engine: runs every rule against several normalised views of the prompt. */
public class InjectionRuleDetector {

    public static final String NAME = "rules";

    private final List<InjectionRule> rules;

    public InjectionRuleDetector() {
        this(InjectionRules.defaults());
    }

    public InjectionRuleDetector(List<InjectionRule> rules) {
        this.rules = List.copyOf(rules);
    }

    public int ruleCount() {
        return rules.size();
    }

    public List<Finding> scan(String prompt) {
        List<String> views = TextNormalizer.variants(prompt);
        String squashed = TextNormalizer.squash(prompt);
        List<Finding> findings = new ArrayList<>();

        for (InjectionRule rule : rules) {
            String evidence = null;
            for (String view : views) {
                Matcher m = rule.pattern().matcher(view);
                if (m.find()) {
                    evidence = m.group();
                    break;
                }
            }
            boolean obfuscated = false;
            if (evidence == null) {
                for (String phrase : rule.squashedPhrases()) {
                    if (squashed.contains(phrase)) {
                        evidence = phrase;
                        obfuscated = true;
                        break;
                    }
                }
            }
            if (evidence != null) {
                String description = obfuscated ? rule.description() + " [obfuscated]" : rule.description();
                findings.add(Finding.of(NAME, rule.id(), rule.category(), rule.severity(), description,
                        evidence, Finding.Stage.INPUT));
            }
        }
        return findings;
    }
}
