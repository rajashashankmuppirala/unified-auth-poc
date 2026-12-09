# Downstream service changes: adopting the shared starter

## Steps per service

1. Add the dependency on `internal-security-starter` and remove the service's own token-validation configuration.
2. Declare **required** properties (there are no defaults that weaken security):

```yaml
platform:
  security:
    role: service                          # mandatory, no default; a service cannot start without it
    ssl-bundle: keyserver                  # trust of the server CA, with hostname verification, used to fetch keys
    issuer-uri: https://auth.uagp.test:9000
    jwk-set-uri: https://auth.uagp.test:9000/oauth2/jwks
    audience: service-a                    # exactly this one
    allowed-callers: [api-gateway]         # client_id values permitted to present tokens
    own-scopes: [project:read, project:write, project:admin]   # authorities are built only from these
    workloads:                             # exact certificate identity of each permitted caller
      api-gateway: "CN=api-gateway,OU=workload,O=uagp"
```

(These are Service A's real settings from `sample-service-a/src/main/resources/application.yaml`.)

3. Map each existing authorization check to one of `own-scopes`. Scopes carried for delegation grant nothing here (ADR-0016).
4. Configure the server to require client certificates from the workload CA and to expose the verified chain to the application; the starter compares the certificate identity with the token's `client_id` (and `act.sub`).
5. Keep **business** authorization (ownership, visibility) in the service; the POC's `BusinessAuthorizationIT` shows the pattern (404 for resources the caller may not see).
6. Do not add any property that disables validation: none exists, by design (`PlatformSecurityPropertiesTest`).

## What the starter does not contain

Sign-in, token issuance, PAT handling, mechanism-specific logic. `StarterDependencyRulesTest` checks this.

## Outbound calls (delegation, machine calls)

Use the starter's client to exchange the incoming internal token for a token addressed to the next service (one hop) or to obtain a `client_credentials` machine token for background work. Both go to the private listener with the service's own certificate.
