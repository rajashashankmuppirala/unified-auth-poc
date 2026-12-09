package com.shashank.unifiedauth.projects;

import org.springframework.http.HttpStatus;

/** A business error that becomes a problem+json response without any internal detail. */
public class ProblemException extends RuntimeException {
    private final HttpStatus status;
    public ProblemException(HttpStatus status, String message) { super(message); this.status = status; }
    public HttpStatus status() { return status; }
}
