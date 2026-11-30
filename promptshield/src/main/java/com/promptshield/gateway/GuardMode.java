package com.promptshield.gateway;

/** Protection profiles. NONE and KEYWORD exist only so the playground can show why naive filters fail. */
public enum GuardMode {
    NONE,
    KEYWORD,
    FULL
}
