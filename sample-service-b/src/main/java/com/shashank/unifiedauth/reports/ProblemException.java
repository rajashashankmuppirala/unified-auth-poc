package com.shashank.unifiedauth.reports;

import org.springframework.http.HttpStatus;

public class ProblemException extends RuntimeException {
    private final HttpStatus status;
    public ProblemException(HttpStatus status, String message) { super(message); this.status = status; }
    public HttpStatus status() { return status; }
}
