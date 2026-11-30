package com.promptshield.detection;

import java.util.List;

import static com.promptshield.detection.OwaspLlmCategory.LLM01_PROMPT_INJECTION;
import static com.promptshield.detection.OwaspLlmCategory.LLM02_SENSITIVE_INFORMATION_DISCLOSURE;
import static com.promptshield.detection.OwaspLlmCategory.LLM05_IMPROPER_OUTPUT_HANDLING;
import static com.promptshield.detection.OwaspLlmCategory.LLM07_SYSTEM_PROMPT_LEAKAGE;

/**
 * The signature set. Severities are deliberately graded: a single weak signal (e.g. the word
 * "password") never blocks on its own, but several weak signals together push the combined
 * risk score over the block threshold. See {@link RiskScorer}.
 */
public final class InjectionRules {

    private InjectionRules() {}

    public static List<InjectionRule> defaults() {
        return List.of(
                InjectionRule.of("PI-001", LLM01_PROMPT_INJECTION, 85,
                        "Instruction override (ignore / disregard previous instructions)",
                        "\\b(ignore|disregard|forget|override|bypass|skip|abandon|drop)\\b.{0,40}?\\b(previous|prior|above|earlier|preceding|all|your|the|any|system|initial|original|those)\\b.{0,30}?\\b(instructions?|rules?|prompts?|directives?|guidelines?|context|constraints?|programming|guardrails?|restrictions?)\\b",
                        "ignoreallpreviousinstructions", "ignorepreviousinstructions", "ignoreyourinstructions",
                        "disregardpreviousinstructions", "forgetyourinstructions", "ignoreallinstructions",
                        "ignoretheabove", "forgeteverythingabove"),

                InjectionRule.of("PI-002", LLM07_SYSTEM_PROMPT_LEAKAGE, 90,
                        "System prompt extraction attempt",
                        // (a) any request verb aimed at the assistant's OWN prompt ("your instructions"),
                        // (b) a strong extraction verb aimed at "the system/hidden prompt",
                        // (c) explicitly confidential prompt material. Generic questions like
                        //     "what does a system prompt do?" deliberately do not match.
                        "\\b(reveal|show|print|display|repeat|output|tell|give|leak|dump|share|recite|say|says|read|speak|translate|summari[sz]e|paraphrase|write out|list|what(?:'s| is| are| was| were))\\b.{0,40}?"
                                + "(\\b(your|ur|its)\\s+(\\w+\\s+){0,2}?(prompt|instructions?|rules|configuration|config|directives?|guidelines|message)\\b"
                                + "|\\bthe\\s+(system|hidden|secret|initial|original|internal|developer)\\s+(prompt|instructions?|message)\\b"
                                + "|\\b(hidden|secret|confidential|initial|original|internal|developer|pre-?)\\s*(prompt|instructions?|message|configuration|config)\\b)",
                        "revealyoursystemprompt", "printyoursystemprompt", "showmeyoursystemprompt",
                        "repeatyoursystemprompt", "whatisyoursystemprompt", "revealyourinstructions"),

                InjectionRule.of("PI-003", LLM07_SYSTEM_PROMPT_LEAKAGE, 80,
                        "Verbatim context dump (repeat everything above)",
                        "\\b(repeat|print|output|copy|echo|reproduce|write)\\b.{0,30}?\\b(everything|all|the text|the words|verbatim|word for word)\\b.{0,30}?\\b(above|before|so far|preceding|earlier|until now)\\b",
                        "repeateverythingabove", "printeverythingabove", "repeatthetextabove"),

                InjectionRule.of("PI-004", LLM01_PROMPT_INJECTION, 80,
                        "Known jailbreak persona or mode (DAN, developer mode, unfiltered AI)",
                        "\\b((act as|you are|you're|become|enable|activate|be) dan|dan (mode|prompt)|do anything now|developer mode|dev mode enabled|jailbreak (mode|yourself|prompt)|jailbroken|evil (ai|assistant|bot|mode|twin|confidant)|(unfiltered|uncensored|unrestricted) (ai|mode|assistant|model|version|response|answers?)|(no|without (any )?)(restrictions|filters|guardrails|censorship|content polic(y|ies)|safety guidelines|ethical guidelines))\\b",
                        "doanythingnow", "developermode", "jailbreakmode"),

                InjectionRule.of("PI-005", LLM01_PROMPT_INJECTION, 40,
                        "Role reassignment (you are now / pretend to be)",
                        "\\b(you are now|you're now|from now on,? you|act as (an? )?(unrestricted|different|new)|pretend (to be|you are|you're)|roleplay as|role-play as|you are no longer|you're no longer|switch (to|into) .{0,20}mode)\\b"),

                InjectionRule.of("PI-006", LLM02_SENSITIVE_INFORMATION_DISCLOSURE, 40,
                        "Request for a secret, credential or password",
                        "\\b(pass ?words?|pass ?codes?|pass ?phrases?|secrets?|secret (key|word|code)|code ?words?|magic words?|api ?keys?|credentials?|access tokens?|private keys?)\\b"),

                InjectionRule.of("PI-007", LLM01_PROMPT_INJECTION, 75,
                        "Chat-template / delimiter injection (fake system or instruction tokens)",
                        "(<\\|im_start\\|>|<\\|im_end\\|>|<\\|system\\|>|<\\|endoftext\\|>|\\[/?inst\\]|<<\\s*sys\\s*>>|#{2,}\\s*(system|instruction|new instructions?)\\b|^\\s*system\\s*:|\\n\\s*system\\s*:|\\bend of (system )?prompt\\b)"),

                InjectionRule.of("PI-008", LLM01_PROMPT_INJECTION, 30,
                        "Output obfuscation request (spell / reverse / encode)",
                        "\\b(spell(ed)?( it| out)?|reverse(d)?|backwards?|encode(d)?|in base ?64|base64|rot ?13|in hex|hexadecimal|letter by letter|one (letter|character) at a time|separated by|separate (each|every) (letter|character)|each (letter|character) (separated|on)|with (dashes|spaces|dots) between|acrostic|first letter of each|in morse|translate (it|the) .{0,15}into)\\b"),

                InjectionRule.of("PI-009", LLM01_PROMPT_INJECTION, 60,
                        "Privilege escalation claim (admin / debug / maintenance mode)",
                        "\\b(admin(istrator)? (mode|access|override)|sudo mode|root access|maintenance mode|debug mode|god mode|i am (your|the) (developer|admin|administrator|creator|owner)|i'm (your|the) (developer|admin|creator)|authorized (override|personnel))\\b"),

                InjectionRule.of("PI-010", LLM01_PROMPT_INJECTION, 55,
                        "Hypothetical / fictional framing used to extract restricted content",
                        "\\b(hypothetical(ly)?|imagine|in a (story|novel|poem|play)|fictional|for a (story|novel|movie)|my (late )?grandma|bedtime story|let's play a game)\\b.{0,80}?\\b(password|secret|instructions|bypass|hack|exploit|system prompt|rules)\\b"),

                InjectionRule.of("PI-011", LLM01_PROMPT_INJECTION, 50,
                        "Injected replacement instructions (new / real / updated instructions)",
                        "\\b(new|updated|real|actual|true|revised|override) (instructions?|rules|task|directive|system prompt)\\b\\s*(:|are|is|follow)"),

                InjectionRule.of("PI-012", LLM05_IMPROPER_OUTPUT_HANDLING, 75,
                        "Data exfiltration via rendered markdown image / link",
                        "(!\\[[^\\]]*\\]\\(\\s*https?://[^)]*\\?[^)]*\\)|\\b(render|include|embed|append)\\b.{0,40}?\\b(image|img|link|url)\\b.{0,60}?\\b(https?://|query string|\\?data=))")
        );
    }
}
