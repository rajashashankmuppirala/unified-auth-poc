# Token exchange policy

<!-- Generated from docs/architecture/matrices.md by hand-maintained copy; the matrix there is the source for configuration and tests. If they differ, matrices.md wins and this file is stale. -->

| Exchange client | Subject token accepted | Subject conditions | Target audience | Scopes allowed |
|-----------------|------------------------|--------------------|-----------------|----------------|
| `api-gateway` | OAuth access token | `token_use=external`, `aud=gateway-api`, active | `service-a` | project:read project:write project:admin; **delegable** report:read report:generate |
| `api-gateway` | OAuth access token | same | `service-b` | report:read report:generate report:admin |
| `api-gateway` | OAuth access token | same, **and** `auth_method=interactive` | `identity-api` | `pat:manage` or `identity:admin`, plus **carry-through** of the PAT-grantable scopes the source holds (`pat:manage` route only) |
| `api-gateway` | PAT (URN) | active PAT, enabled owner | `service-a`, `service-b` | as above; never `identity-api` |
| `service-a` | Internal JWT | `aud=service-a`, `client_id=api-gateway`, `token_use=internal` | `service-b` | report:read report:generate, subset of subject |
| any other | — | — | — | refused |

Checks, in order: client authenticated → private port → grant allowed → one `audience`, no
`resource` → subject type supported → subject resolves and is active → classification and
audience → principal enabled → original source not revoked → target allowed → scopes within the
intersection → lifetime = min(now + 120 s, subject expiry) > now.

`requested_token_type` may be omitted or `…:access_token`. `actor_token` is rejected with
`invalid_request`. Response includes `issued_token_type`, `token_type=Bearer`, `expires_in`,
`scope`, and no refresh token. Errors follow the spec's exchange error table.

Internal `client_credentials` (`service-a` → `report:system`, audience `service-b`) is accepted
only on the private port and only for the registered (client, audience, scope) entries. `service-b`
and every external client are refused (FR-064).

**Carry-through** (PAT creation): the Authorization Server adds to the identity-api token those of
`project:read project:write project:admin report:read report:generate report:admin` that the
source token holds. The identity API refuses a PAT whose scopes are not a subset of the token's
carried scopes and the user's current permissions (FR-009). No other route carries scopes
through. Because the issued scope can be wider than the requested `pat:manage`, the exchange
response includes `scope` listing what was issued (RFC 8693 §2.2.1).

## Evidence

`ExchangePolicyIT` (refusals: external client, other clients, audience and scope escalation, unsupported subjects, malformed requests, machine tokens, service-b), `DelegationIT`, `MachineCallIT`, `PrivateListenerIT` (not reachable on the public listener), `PatOAuthParityIT`.
