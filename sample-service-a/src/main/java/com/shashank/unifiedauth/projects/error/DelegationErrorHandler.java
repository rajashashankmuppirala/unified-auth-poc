package com.shashank.unifiedauth.projects.error;

import com.shashank.unifiedauth.projects.ProblemException;
import java.net.ConnectException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.nio.channels.ClosedChannelException;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.ResourceAccessException;

/**
 * The one place that turns a failure of a service-to-service operation into an answer (T142, FR-065, G-10). Never any upstream detail: the caller learns
 * only the class of failure. Exchange refused: 403. Authorization Server unavailable or slow: 503. Target unreachable, 5xx or 401: 502. Target timeout: 504.
 * Any other target 4xx passes through with its own status and a fixed sentence.
 */
public final class DelegationErrorHandler {

    private DelegationErrorHandler() { }

    /** the Authorization Server answered the exchange or the client-credentials request with this status */
    public static ProblemException exchangeStatus(int status) {
        if (status >= 400 && status < 500) return new ProblemException(HttpStatus.FORBIDDEN, "The request on behalf of the user was refused.");
        return unavailable();
    }

    /** the Authorization Server could not be reached or did not answer in time */
    public static ProblemException exchangeFailure(Throwable t) {
        return unavailable();
    }

    public static ProblemException unavailable() {
        return new ProblemException(HttpStatus.SERVICE_UNAVAILABLE, "The authorization service is temporarily unavailable.");
    }

    /** Service B answered with this status */
    public static ProblemException targetStatus(int status) {
        if (status == 401 || status >= 500) return new ProblemException(HttpStatus.BAD_GATEWAY, "The reports service could not complete the request.");
        HttpStatus passthrough = HttpStatus.resolve(status);
        return new ProblemException(passthrough == null ? HttpStatus.BAD_GATEWAY : passthrough, "The reports service refused the request.");
    }

    /** Service B could not be reached (502) or did not answer in time (504) */
    public static ProblemException targetFailure(Throwable t) {
        if (isReadTimeout(t)) return new ProblemException(HttpStatus.GATEWAY_TIMEOUT, "The reports service did not answer in time.");
        return new ProblemException(HttpStatus.BAD_GATEWAY, "The reports service could not complete the request.");
    }

    /** a connect timeout means "unreachable"; a timeout after the connection was made means the target was slow */
    static boolean isReadTimeout(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause() == c ? null : c.getCause()) {
            if (c instanceof HttpConnectTimeoutException || c instanceof ConnectException || c instanceof ClosedChannelException) return false;
            if (c instanceof HttpTimeoutException || c instanceof java.net.SocketTimeoutException) return true;
            if (c instanceof ResourceAccessException r && r.getCause() == null) return false;
        }
        return false;
    }
}
