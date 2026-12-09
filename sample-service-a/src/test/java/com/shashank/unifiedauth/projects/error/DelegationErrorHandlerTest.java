package com.shashank.unifiedauth.projects.error;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.ConnectException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.ResourceAccessException;

/** T142, FR-065: every failure of a service-to-service operation maps to the documented status, with a fixed sentence and no upstream detail. */
class DelegationErrorHandlerTest {

    @Test
    void anExchangeTheAuthorizationServerRefusesIsA403() {
        for (int status : new int[] {400, 401, 403}) assertThat(DelegationErrorHandler.exchangeStatus(status).status()).as("" + status).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void anAuthorizationServerThatFailsOrCannotBeReachedIs503() {
        assertThat(DelegationErrorHandler.exchangeStatus(500).status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(DelegationErrorHandler.exchangeStatus(503).status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(DelegationErrorHandler.exchangeFailure(new ResourceAccessException("x", new ConnectException("refused"))).status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(DelegationErrorHandler.exchangeFailure(new ResourceAccessException("x", new HttpTimeoutException("slow"))).status()).as("slow is also 503").isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
    }

    @Test
    void aTargetThatFailsOrRefusesTheCallerIs502() {
        assertThat(DelegationErrorHandler.targetStatus(500).status()).isEqualTo(HttpStatus.BAD_GATEWAY);
        assertThat(DelegationErrorHandler.targetStatus(503).status()).isEqualTo(HttpStatus.BAD_GATEWAY);
        assertThat(DelegationErrorHandler.targetStatus(401).status()).as("our token was refused: our fault, not the user's").isEqualTo(HttpStatus.BAD_GATEWAY);
        assertThat(DelegationErrorHandler.targetFailure(new ResourceAccessException("x", new ConnectException("refused"))).status()).isEqualTo(HttpStatus.BAD_GATEWAY);
        assertThat(DelegationErrorHandler.targetFailure(new ResourceAccessException("x", new HttpConnectTimeoutException("no route"))).status()).as("never connected").isEqualTo(HttpStatus.BAD_GATEWAY);
    }

    @Test
    void aTargetThatConnectsButDoesNotAnswerInTimeIs504() {
        assertThat(DelegationErrorHandler.targetFailure(new ResourceAccessException("x", new HttpTimeoutException("request timed out"))).status()).isEqualTo(HttpStatus.GATEWAY_TIMEOUT);
        assertThat(DelegationErrorHandler.targetFailure(new ResourceAccessException("x", new java.net.SocketTimeoutException("Read timed out"))).status()).isEqualTo(HttpStatus.GATEWAY_TIMEOUT);
    }

    @Test
    void otherTargetClientErrorsPassThroughWithAFixedSentence() {
        assertThat(DelegationErrorHandler.targetStatus(403).status()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(DelegationErrorHandler.targetStatus(404).status()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(DelegationErrorHandler.targetStatus(400).status()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void noMessageEverCarriesUpstreamDetail() {
        var all = java.util.List.of(DelegationErrorHandler.exchangeStatus(403), DelegationErrorHandler.exchangeStatus(500), DelegationErrorHandler.targetStatus(500),
                DelegationErrorHandler.targetStatus(404), DelegationErrorHandler.targetFailure(new ResourceAccessException("secret-host.internal:8443", new ConnectException("tomcat.uagp.internal"))));
        for (var e : all) assertThat(e.getMessage()).doesNotContain("uagp").doesNotContain("internal").doesNotContain("eyJ").doesNotContain(":8443").doesNotContain("Exception");
    }
}
