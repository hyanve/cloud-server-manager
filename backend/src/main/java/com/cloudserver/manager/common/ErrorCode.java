package com.cloudserver.manager.common;

import org.springframework.http.HttpStatus;

public enum ErrorCode {
    UNINITIALIZED(HttpStatus.CONFLICT, "UNINITIALIZED", "System is not initialized"),
    ALREADY_INITIALIZED(HttpStatus.FORBIDDEN, "ALREADY_INITIALIZED", "System is already initialized"),
    VAULT_SEALED(HttpStatus.LOCKED, "VAULT_SEALED", "Vault is sealed, please unlock by logging in"),
    UNAUTHORIZED(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Authentication required"),
    PRE_AUTH_EXPIRED(HttpStatus.UNAUTHORIZED, "PRE_AUTH_EXPIRED", "Pre-authentication session expired or invalid"),
    INVALID_CREDENTIALS(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid username or password"),
    INVALID_2FA(HttpStatus.UNAUTHORIZED, "INVALID_2FA", "Invalid two-factor verification code or passkey"),
    RATE_LIMITED(HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMITED", "Too many failed attempts, please try again later"),
    LAST_2FA_FACTOR(HttpStatus.BAD_REQUEST, "LAST_2FA_FACTOR", "Cannot remove the last remaining 2FA factor"),
    BAD_REQUEST(HttpStatus.BAD_REQUEST, "BAD_REQUEST", "Invalid request"),
    NOT_FOUND(HttpStatus.NOT_FOUND, "NOT_FOUND", "Resource not found"),
    INTERNAL_ERROR(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Internal server error");

    private final HttpStatus httpStatus;
    private final String code;
    private final String defaultMessage;

    ErrorCode(HttpStatus httpStatus, String code, String defaultMessage) {
        this.httpStatus = httpStatus;
        this.code = code;
        this.defaultMessage = defaultMessage;
    }

    public HttpStatus getHttpStatus() {
        return httpStatus;
    }

    public String getCode() {
        return code;
    }

    public String getDefaultMessage() {
        return defaultMessage;
    }
}
