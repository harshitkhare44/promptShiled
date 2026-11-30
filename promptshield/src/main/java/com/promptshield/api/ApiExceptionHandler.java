package com.promptshield.api;

import com.promptshield.api.dto.Dtos;
import com.promptshield.llm.OpenAiCompatibleClient;
import jakarta.validation.ConstraintViolationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.util.List;
import java.util.UUID;

/** Uniform JSON errors. Internal details (stack traces, provider messages) are logged, never returned. */
@RestControllerAdvice
public class ApiExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Dtos.ApiError> invalid(MethodArgumentNotValidException e) {
        List<String> details = e.getBindingResult().getFieldErrors().stream()
                .map(f -> f.getField() + ": " + f.getDefaultMessage()).toList();
        return error(HttpStatus.BAD_REQUEST, "Validation failed", details);
    }

    @ExceptionHandler(ConstraintViolationException.class)
    public ResponseEntity<Dtos.ApiError> constraint(ConstraintViolationException e) {
        return error(HttpStatus.BAD_REQUEST, "Validation failed",
                e.getConstraintViolations().stream().map(v -> v.getPropertyPath() + ": " + v.getMessage()).toList());
    }

    @ExceptionHandler({HttpMessageNotReadableException.class, MethodArgumentTypeMismatchException.class})
    public ResponseEntity<Dtos.ApiError> unreadable(Exception e) {
        return error(HttpStatus.BAD_REQUEST, "Malformed request", List.of());
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<Dtos.ApiError> mediaType(HttpMediaTypeNotSupportedException e) {
        return error(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json", List.of());
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Dtos.ApiError> method(HttpRequestMethodNotSupportedException e) {
        return error(HttpStatus.METHOD_NOT_ALLOWED, "Method not allowed", List.of());
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Dtos.ApiError> status(ResponseStatusException e) {
        HttpStatus status = HttpStatus.valueOf(e.getStatusCode().value());
        return error(status, e.getReason() == null ? status.getReasonPhrase() : e.getReason(), List.of());
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<Dtos.ApiError> notFound(NoResourceFoundException e) {
        return error(HttpStatus.NOT_FOUND, "Not found", List.of());
    }

    @ExceptionHandler(OpenAiCompatibleClient.LlmProviderException.class)
    public ResponseEntity<Dtos.ApiError> provider(OpenAiCompatibleClient.LlmProviderException e) {
        log.warn("LLM provider failure: {}", e.getMessage());
        return error(HttpStatus.BAD_GATEWAY, "Upstream model unavailable", List.of());
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Dtos.ApiError> unexpected(Exception e) {
        String id = UUID.randomUUID().toString();
        log.error("Unhandled error {}", id, e);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(new Dtos.ApiError(500, "Internal error", List.of(), id));
    }

    private static ResponseEntity<Dtos.ApiError> error(HttpStatus status, String message, List<String> details) {
        return ResponseEntity.status(status).body(new Dtos.ApiError(status.value(), message, details, null));
    }
}
