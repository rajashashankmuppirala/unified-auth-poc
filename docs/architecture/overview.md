# Architecture Overview

Status (Phase 9, 2026-12-09): this document was reviewed against the running system; it describes what was built. More diagrams are in [`diagrams.md`](diagrams.md); results per criterion in [`traceability.md`](traceability.md) and [`../verification-report.md`](../verification-report.md).

## Components and network boundaries

```mermaid
flowchart LR
  subgraph host[Developer machine]
    B[Browser]
    C[CLI / external client]
  end
  subgraph edge[edge network - published ports]
    GW[api-gateway :8443]
  end
  subgraph backend[backend network - internal, nothing published]
    AS[authorization-server :9000 browser-facing through Gateway]
    KC[keycloak :8444 browser-facing through Gateway]
    ASP[authorization-server :9443 mTLS]
    TC[Tomcat :8443]
    SA[service-a.war]
    SB[service-b.war]
    TC --- SA
    TC --- SB
  end
  B -->|HTTPS| GW
  GW -->|HTTPS: auth host| AS
  GW -->|HTTPS: idp host| KC
  C -->|HTTPS| GW
  AS -->|HTTPS back channel| KC
  AS === ASP
  GW -->|exchange, introspection, identity API| ASP
  GW -->|business calls| TC
  SA -->|exchange, client credentials| ASP
  SA -->|calls service-b| TC
  TC -->|JWKS| AS
```

Every workload connection (Gateway to Tomcat, Gateway or Service A to the Authorization Server's private listener) uses mutual TLS.

## Containers

| Container | Hostname(s) | Ports (published?) | Networks | Certificates held | Volumes |
|-----------|-------------|--------------------|----------|-------------------|---------|
| `certs` (one-shot) | — | none | none | creates all | certs |
| `api-gateway` | `app-a.uagp.test`, `app-b.uagp.test`, `bff.uagp.test`, `auth.uagp.test`, `idp.uagp.test` | 8443 (yes) | edge, backend | server: gateway; client: `api-gateway` | certs (own) |
| `authorization-server` | `auth.uagp.internal` | 9000 (no), 9443 (no) | backend | server: auth public, auth private; trusts workload CA | as-data, as-keys, certs (own) |
| `keycloak` | `idp.uagp.internal` | 8444 (no) | backend | server: idp | none (realm import) |
| `tomcat` | `idp.uagp.internal` | backend → Keycloak |
| `tomcat.uagp.internal` | 8443 (no) | backend | server: tomcat; client: `service-a`; trusts workload CA | svc-data, certs (own) |
| `tests-public` | — | none | edge | server CA; `rogue` | reports |
| `tests-private` | — | none | backend | server CA; dev workload keys | reports |
| `tests-cross` | — | none | edge, backend | server CA; dev workload keys; `rogue`, `intruder`, `expired` | reports |

`tests-cross` runs the cases that need both sides (internal token at the Gateway, Keycloak token
at a service, browser flows). Outages are driven by the host script `scripts/test-outage.sh`;
no container can control Docker.

Each runtime container mounts its own key material. Compose checks listener readiness with TCP connections.

## Hostname setup

Add once to `/etc/hosts` (needed only for browsing from the host):

```text
127.0.0.1 app-a.uagp.test app-b.uagp.test bff.uagp.test auth.uagp.test idp.uagp.test
```

Containers resolve the same names through Compose network aliases:

| Name | Resolves on |
|------|-------------|
| `app-a/app-b/bff.uagp.test` | edge and backend → Gateway |
| `auth.uagp.test` | edge and backend → Gateway |
| `auth.uagp.internal` | backend → authorization-server |
| `idp.uagp.test` | edge and backend → Gateway |
| `idp.uagp.internal` | backend → Keycloak |
| `tomcat.uagp.internal` | backend → tomcat |

## Canonical URLs

| Item | Value |
|------|-------|
| Issuer | `https://auth.uagp.test:8443` |
| Discovery | `https://auth.uagp.test:8443/.well-known/openid-configuration` |
| JWKS for public clients | `https://auth.uagp.test:8443/oauth2/jwks` |
| JWKS for the Gateway and services | `https://auth.uagp.internal:9000/oauth2/jwks` |
| Private token endpoint | `https://auth.uagp.internal:9443/oauth2/token` |
| Upstream issuer | `https://idp.uagp.test:8443/realms/uagp` |
| Federation callback | `https://auth.uagp.test:8443/login/oauth2/code/keycloak` |
| app-a redirect | `https://app-a.uagp.test:8443/callback` |
| app-b redirect | `https://app-b.uagp.test:8443/callback` |
| BFF redirect | `https://bff.uagp.test:8443/login/oauth2/code/uagp` |
| Post-logout | the root URL of each app |

## Public paths

| Host | Path | Destination |
|------|------|-------------|
| app-a, app-b, bff | `/`, static assets, `/callback` | Gateway static UI |
| any Gateway host | `/api/**` | Bearer API routes |
| bff | `/oauth2/authorization/uagp`, `/login/oauth2/code/uagp`, `/bff/**`, `/ui-api/**` | BFF (when enabled) |
| auth | `/oauth2/authorize`, `/oauth2/token`, `/oauth2/revoke`, `/oauth2/jwks`, `/.well-known/**`, `/userinfo`, `/connect/logout`, `/login`, `/logout`, `/oauth2/authorization/keycloak`, `/login/oauth2/code/keycloak` | Authorization Server |
| idp | `/realms/uagp/**`, `/resources/**` | Keycloak (no bootstrap administrator account is created) |

Not public: `/oauth2/introspect` and the exchange grant (private port only), `/api/**` on the
Authorization Server, all management ports, Tomcat.

## OAuth access through the Gateway

```mermaid
sequenceDiagram
  participant C as Client
  participant G as Gateway
  participant A as Authorization Server
  participant S as Service
  C->>G: GET /api/reports (Bearer external JWT)
  G->>G: validate signature, issuer, aud=gateway-api, type
  G->>G: route policy: scopes, principal type
  G->>A: token exchange (audience=service-b, scope=report:read)
  A->>A: client, active source, principal status, intersection, lifetime
  A-->>G: internal JWT (aud=service-b, 120 s)
  G->>S: GET /service-b/api/reports (Bearer internal JWT)
  S->>S: starter validation, method and resource checks
  S-->>G: 200
  G-->>C: 200
```

## PAT access

```mermaid
sequenceDiagram
  participant C as Script
  participant G as Gateway
  participant A as Authorization Server
  participant S as Service A
  C->>G: GET /api/projects (Bearer pat_...)
  G->>A: introspect (Gateway client only)
  A-->>G: active, sub, scope, reference
  G->>G: route policy
  G->>A: token exchange (subject_token_type=PAT URN)
  A->>A: validate the PAT again, intersect
  A-->>G: internal JWT
  G->>S: forward with internal JWT
```

## Delegation and machine calls

```mermaid
sequenceDiagram
  participant G as Gateway
  participant SA as Service A
  participant A as Authorization Server
  participant SB as Service B
  G->>SA: internal JWT aud=service-a (project:write report:generate)
  SA->>A: exchange subject=that JWT, audience=service-b, scope=report:generate
  A->>A: path allowed, source still valid, subset, expiry cap
  A-->>SA: JWT aud=service-b, sub=user, act=service-a(api-gateway)
  SA->>SB: POST /api/reports/generate
  Note over SA,SB: Background operation instead
  SA->>A: client_credentials (scope=report:system)
  A-->>SA: JWT sub=service-a, no act
  SA->>SB: POST /api/internal/reports/rebuild
```

## Federated sign-in

```mermaid
sequenceDiagram
  participant B as Browser (app-a)
  participant A as Authorization Server
  participant K as Keycloak
  B->>A: authorize (PKCE S256, state, nonce)
  A->>K: OIDC authorization request
  K-->>A: code
  A->>K: token (back channel)
  A->>A: map (iss, sub) to local user and discard upstream access token
  A-->>B: its own authorization code
  B->>A: token (code + verifier)
  A-->>B: external access token and ID token
```
