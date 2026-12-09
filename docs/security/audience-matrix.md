# Audience matrix

Every access token has **exactly one** audience. A validator accepts only its own.

| Audience | Token kind | Issued to / for | Accepted by | Produced by |
|----------|-----------|-----------------|-------------|-------------|
| `gateway-api` | external (`token_use=external`) | `spa-app-a`, `spa-app-b`, `gateway-bff` (users); `external-automation-client` (machine) | Gateway only | Authorization Server, interactive or client-credentials grant |
| `service-a` | internal (`token_use=internal`) | the Gateway, for a user, machine or PAT call to projects | `service-a.war` only | Authorization Server, RFC 8693 exchange |
| `service-b` | internal | the Gateway (reports), `service-a` (delegation and `report:system`) | `service-b.war` only | Authorization Server, exchange or internal client credentials |
| `identity-api` | internal | the Gateway, for PAT and user administration | the Authorization Server's identity API chain | Authorization Server, exchange of an **interactive** user token |

ID tokens have the SPA or BFF client as audience and are rejected everywhere as API credentials. Upstream (Keycloak) tokens never leave the Authorization Server.

## Which exchange may reach which audience

See [`exchange-policy.md`](exchange-policy.md). In short: the Gateway reaches `service-a`, `service-b` and `identity-api`; `service-a` reaches only `service-b`; `service-b` and every external client reach nothing.

## Evidence

`ExternalTokenProfileIT` (external tokens carry only `gateway-api`), `ExchangePolicyIT` (one audience, no `resource`), `ServiceCrossAudienceIT` (a token for A is refused at B and vice versa),
`InternalTokenValidationTest` (wrong audience, multiple audiences), `ResourceServerRejectionIT` and `UpstreamTokenRejectionIT` (external, ID, upstream tokens at a service).
