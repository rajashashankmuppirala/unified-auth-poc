# Client registration matrix

<!-- Generated from docs/architecture/matrices.md by hand-maintained copy; the matrix there is the source for configuration and tests. If they differ, matrices.md wins and this file is stale. -->

Access token TTL: external 300 s, internal 120 s. All access tokens are self-contained JWTs.

| Client | Type / authentication | Grants | Redirects | Token audience | Scopes | Notes |
|--------|----------------------|--------|-----------|----------------|--------|-------|
| `spa-app-a` | Public, `none`, PKCE required | authorization_code | app-a `/callback` | `gateway-api` | openid profile project:* report:read report:generate pat:manage identity:admin | No refresh token; may revoke its own tokens |
| `spa-app-b` | Public, `none`, PKCE required | authorization_code | app-b `/callback` | `gateway-api` | openid profile report:read report:generate report:admin | Same model |
| `gateway-bff` | Confidential, `client_secret_basic`, PKCE | authorization_code, refresh_token | BFF callback | `gateway-api` | as `spa-app-a` plus report:admin | Refresh TTL 30 min, rotated |
| `external-automation-client` | Confidential, `client_secret_basic` | client_credentials | — | `gateway-api` | report:read | No exchange |
| `api-gateway` | Confidential, `tls_client_auth` | token-exchange | — | per policy | all user scopes | Introspection allowed |
| `service-a` | Confidential, `tls_client_auth` | token-exchange, client_credentials | — | `service-b` only | report:read report:generate report:system | No introspection |
| `service-b` | Confidential, `tls_client_auth` | client_credentials | — | none | none | Registered to prove refusal; makes no calls |

`project:*` means `project:read project:write project:admin`. Client registration limits what may
be requested; the issued `scope` claim is further limited to the user's permissions.
**Limitation**: a `report:admin` PAT can be created only through `gateway-bff`, because `spa-app-a` lacks
`report:admin` and `spa-app-b` lacks `pat:manage`.

Tested by `ClientRegistrationMatrixTest` (the configuration is compared with this table) and `PkceFlowIT`, `ClientCredentialsIT`, `ExchangePolicyIT`.
