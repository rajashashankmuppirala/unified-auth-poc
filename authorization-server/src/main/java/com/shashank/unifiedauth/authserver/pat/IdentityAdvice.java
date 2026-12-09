package com.shashank.unifiedauth.authserver.pat;

import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/** problem+json for identity-API business errors; never an internal detail or a credential */
@RestControllerAdvice(basePackages = "com.shashank.unifiedauth.authserver")
class IdentityAdvice {

    @ExceptionHandler(PatException.class)
    ResponseEntity<Map<String, Object>> pat(PatException e) { return body(e.status(), e.getMessage()); }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<Map<String, Object>> unreadable(HttpMessageNotReadableException e) { return body(HttpStatus.BAD_REQUEST, "The request body is not valid."); }

    static ResponseEntity<Map<String, Object>> body(HttpStatus status, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "about:blank"); m.put("title", status.getReasonPhrase()); m.put("status", status.value()); m.put("detail", detail);
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON).header("Cache-Control", "no-store").body(m);
    }
}
