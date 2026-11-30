package com.promptshield.security;

import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;

/** Minimal JSON error writer for filters/interceptors that run before Spring MVC's exception handling. */
public final class JsonErrors {

    private JsonErrors() {}

    public static void write(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        String safe = message.replace("\\", "\\\\").replace("\"", "\\\"");
        response.getWriter().write("{\"status\":" + status + ",\"error\":\"" + safe + "\",\"details\":[]}");
    }
}
