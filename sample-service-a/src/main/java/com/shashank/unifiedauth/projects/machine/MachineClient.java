package com.shashank.unifiedauth.projects.machine;

import com.shashank.unifiedauth.projects.delegation.DelegationClient;
import java.util.Map;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;

/**
 * Service A acting as ITSELF (T140, FR-039, UC-19, G-09): OAuth2 client credentials on the private listener, scope {@code report:system} only. The token has subject
 * {@code service-a}, no actor and no user; no user identity is ever passed to this client, by construction (no parameter accepts one).
 */
@Component
public class MachineClient {

    private final DelegationClient client;

    public MachineClient(DelegationClient client) { this.client = client; }

    public Map<String, Object> rebuildReports() {
        String token = client.machineToken("report:system");
        return client.callServiceB(token, HttpMethod.POST, "/api/internal/reports/rebuild", null, new ParameterizedTypeReference<Map<String, Object>>() { });
    }
}
