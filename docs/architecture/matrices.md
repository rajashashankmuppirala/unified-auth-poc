# Policy Matrices

These tables are the source for immutable configuration and for tests.

## Scope and role

| Scope | USER | VIEWER | ADMIN | Machine-only | PAT allowed |
|-------|------|--------|-------|--------------|-------------|
| `project:read` | ✓ | ✓ | ✓ | | ✓ |
| `project:write` | ✓ | | ✓ | | ✓ |
| `project:admin` | | | ✓ | | ✓ |
| `report:read` | ✓ | ✓ | ✓ | | ✓ |
| `report:generate` | ✓ | | ✓ | | ✓ |
| `report:admin` | | | ✓ | | ✓ |
| `report:system` | | | | ✓ | never |
| `pat:manage` | ✓ | ✓ | ✓ | | never |
| `identity:admin` | | | ✓ | | never |
| `openid`, `profile` | sign-in only; never in internal tokens | | | | never |

Effective scope = credential ∩ principal ∩ exchange client ∩ target ∩ operation. A role never
widens a narrower credential.

## Client registration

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

## Token exchange policy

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

## Route authorization

`U` user, `M` machine. Mechanisms: `jwt`, `pat`, `session` (the `/ui-api` twin of a route).

| Public path | Methods | Private destination | Audience | Required scopes (+ delegable) | Principals | Mechanisms |
|-------------|---------|---------------------|----------|-------------------------------|------------|------------|
| `/api/projects`, `/api/projects/{id}` | GET | service-a | service-a | project:read | U, M | jwt, pat |
| `/api/projects` | POST | service-a | service-a | project:write | U | jwt, pat |
| `/api/projects/{id}` | PUT | service-a | service-a | project:write | U | jwt, pat |
| `/api/projects/{id}/reports` | GET | service-a | service-a | project:read + report:read | U | jwt, pat |
| `/api/projects/{id}/generate-report` | POST | service-a | service-a | project:write + report:generate | U | jwt, pat |
| `/api/admin/projects/{id}/archive` | POST | service-a | service-a | project:admin | U | jwt, pat |
| `/api/admin/projects/rebuild-reports` | POST | service-a | service-a | project:admin | U | jwt |
| `/api/reports`, `/api/reports/{id}` | GET | service-b | service-b | report:read | U, M | jwt, pat |
| `/api/reports/generate` | POST | service-b | service-b | report:generate | U | jwt, pat |
| `/api/admin/reports/{id}/purge` | POST | service-b | service-b | report:admin | U | jwt, pat |
| `/api/pats`, `/api/pats/{id}` | GET, POST, DELETE | AS identity API | identity-api | pat:manage (+ carry-through on POST) | U | jwt (interactive) |
| `/api/admin/pats` | GET | AS identity API | identity-api | identity:admin | U | jwt (interactive) |
| `/api/admin/pats/{id}` | DELETE | AS identity API | identity-api | identity:admin | U | jwt (interactive) |
| `/api/admin/users/{id}/enable` | POST | AS identity API | identity-api | identity:admin | U | jwt (interactive) |
| `/api/admin/users/{id}/disable` | POST | AS identity API | identity-api | identity:admin | U | jwt (interactive) |
| `/api/admin/users/{id}/roles` | PUT | AS identity API | identity-api | identity:admin | U | jwt (interactive) |
| `/api/demo/context` | GET | service-a | service-a | project:read | U, M | jwt, pat |

- `/ui-api/**` mirrors the business, PAT, and demo routes with mechanism `session` and CSRF.
- `/api/internal/**` has **no** Gateway route.
- Any unlisted path or method is denied.
- Destinations are fixed: `https://tomcat.uagp.internal:8443/service-{a|b}` and
  `https://auth.uagp.internal:9443`.
- PAT management is protected by an internal JWT with `aud=identity-api` that the Gateway
  obtained by exchanging an interactive user token; the identity API checks audience, scope,
  `auth_method`, and the Gateway certificate.
