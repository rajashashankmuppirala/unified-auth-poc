package com.shashank.unifiedauth.authserver.pat;

import org.springframework.http.HttpStatus;

/** A refusal with its HTTP meaning; messages never contain a secret or hash. */
public class PatException extends RuntimeException {
    private final HttpStatus status;
    public PatException(HttpStatus status, String message) { super(message); this.status = status; }
    public HttpStatus status() { return status; }
}
