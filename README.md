# Unified Authentication Gateway: proof of concept

One **Authorization Server** issues every token. One **Gateway** authenticates every external caller (browser, script, machine, personal access token) and turns each credential into a short-lived, single-audience **internal token** that downstream services trust. Services never see an external credential.

## Implementation branches

All three branches publish only Spring Cloud Gateway by default. The Gateway serves both Angular apps, routes API requests, and proxies browser sign-in to the Authorization Server and Keycloak. The backend services run on a private Docker network.

| Branch | Client → Gateway | Gateway → sign-in backends | Internal API calls and token exchange | TLS certificates |
|---|---|---|---|---|
| `main` (this README) | HTTPS on port `8443` | HTTPS with server certificate verification | mTLS for workload calls to downstream services and the private Authorization Server | Gateway and backend server certificates, plus workload client certificates |
| [`spring-gateway-https`](https://github.com/rajashashankmuppirala/unified-auth-poc/blob/spring-gateway-https/README.md) | HTTPS on `127.0.0.1:9444` | HTTP | HTTP | Gateway only. Scripts generate and rotate the development certificate with verified live reload. |
| [`certificate-free-http`](https://github.com/rajashashankmuppirala/unified-auth-poc/blob/certificate-free-http/README.md) | HTTP on `127.0.0.1:8080` | HTTP | HTTP | None. The local demo offers an opt-in loopback port for direct downstream testing. |

All three retain token exchange and downstream JWT validation. On `main`, mTLS lets the downstream service independently verify the calling workload's certificate, with optional binding of the JWT to that certificate. On the HTTP backends, the Gateway and Service A authenticate to the Authorization Server with separate OAuth client secrets. Downstream services use signed `client_id` claims to enforce route-specific allowlists, including Service A's delegation routes into Service B. On those backends, a caller with network access and a copy of a valid bearer token can replay it until expiry.

## Contents

1. [What the POC proves](#1-what-the-poc-proves) 2. [Architecture](#2-architecture) 3. [Tokens and policy](#3-tokens-and-policy) 4. [Prerequisites](#4-prerequisites) 5. [Quick start](#5-quick-start) 6. [Validate every capability](#6-validate-every-capability) 7. [Optional modes](#7-optional-modes) 8. [Automated tests](#8-automated-tests) 9. [Scripts](#9-scripts) 10. [Users, clients and URLs](#10-users-clients-and-urls) 11. [Security status](#11-security-status) 12. [Alternatives to certificates](#12-alternatives-to-certificates-and-how-to-keep-routing-secure) 13. [Cleanup and troubleshooting](#13-cleanup-and-troubleshooting) 14. [Documentation map](#14-documentation-map)

## 1. What the POC proves

| Claim | How it is shown | Where to see it |
|-------|-----------------|-----------------|
| Many external schemes, one internal model | Local and federated PKCE sign-in, client credentials, personal access tokens (PAT) and BFF sessions all end as the same internal token shape at the services | `scripts/demo.sh core`, section 6 |
| Central issuance | Only the Authorization Server signs tokens; the Gateway and services hold public keys only | `docs/security/security-review.md` |
| Least privilege | Effective scope = credential ∩ user ∩ client ∩ target ∩ operation; exactly one audience per token; refusals are never silently narrowed | `ExchangePolicyIT`, `scripts/demo.sh negative` |
| Services validate independently | Signature, issuer, audience, type, classification, caller identity and certificate, regardless of the Gateway | `InternalTokenValidationTest`, `ResourceServerRejectionIT` |
| Subject and actor are preserved | A delegated call carries the user as subject and the service chain as `act` | `DelegationIT` |
| The network is part of the design | Tomcat and the private listener are never published; mutual TLS; optional certificate-bound tokens | `scripts/demo.sh mtls`, `binding` |
| Browsers keep no secrets | PKCE `S256`, no client secret, tokens in memory only (SPA), or none at all (BFF cookie session) | `scripts/demo.sh bff`, Playwright suites |
| Failures close | Authorization Server down gives 503, never pass-through; an exchange failure never forwards the original credential | `scripts/test-outage.sh` |

## 2. Architecture

```mermaid
flowchart LR
  B[Browser or API client] -->|HTTPS :8443| GW[Spring Cloud Gateway<br/>Angular UI, API routing, sign-in proxy]
  subgraph backend[Private backend network]
    AS[Authorization Server<br/>browser-facing endpoints :9000]
    ASP[Authorization Server<br/>private workload listener :9443]
    KC[Keycloak :8444]
    TC[Tomcat<br/>service-a.war and service-b.war]
  end
  GW -->|Verified HTTPS: auth host| AS
  GW -->|Verified HTTPS: idp host| KC
  GW -->|mTLS: exchange, introspect, identity API| ASP
  GW -->|mTLS + internal JWT| TC
  AS --- ASP
  AS -->|HTTPS OIDC back channel| KC
  TC -->|mTLS: delegation and machine tokens| ASP
  TC -->|HTTPS: public signing keys| AS
```

| Component | Technology | Responsibility |
|-----------|-----------|----------------|
| `authorization-server` | Spring Authorization Server, Spring Security 7.2, H2 | Sign-in, PKCE, federation, PAT store and API, token exchange, internal client credentials, discovery, JWKS, revocation |
| `api-gateway` | Spring Cloud Gateway Server MVC | The only external entry; mechanism selection, route policy, exchange, header allow-lists, optional BFF and cache; serves Angular and proxies sign-in |
| `internal-security-starter` | Spring Boot starter | Downstream validation only; no sign-in, issuance or PAT code |
| `sample-service-a`, `sample-service-b` | WARs in one Tomcat 11 | Projects and reports, with ownership rules; Service A delegates to B |
| `sample-ui` | Angular 21 | App A, App B (SPA mode) and the BFF mode UI |
| Keycloak 26 | | Upstream identity provider |
| `integration-tests` | JUnit 6, Playwright (Chromium) | Tests against the real containers |

The Gateway is the only service on the published host port, `8443`. All five public hostnames resolve to that listener. The Gateway serves Angular on the app hosts and proxies an explicit set of OAuth, OIDC, and login routes on the auth and IdP hosts over verified HTTPS. The Authorization Server, Keycloak, and downstream Tomcat have no published ports. Exchange, introspection, the Identity API, and Tomcat business calls remain on the backend network and require workload certificates. Full diagrams, including five more sequences and the certificate model: [`docs/architecture/diagrams.md`](docs/architecture/diagrams.md).

### The core request, in one sequence

```mermaid
sequenceDiagram
  participant C as Client (token or PAT)
  participant G as Gateway
  participant A as Authorization Server (private)
  participant S as Service
  C->>G: GET /api/reports  (Bearer external JWT or pat_...)
  G->>G: validate: signature, iss, aud=gateway-api, typ, token_use  (PAT: introspect)
  G->>G: route policy: scopes, principal type, mechanism
  G->>A: token exchange over mTLS (audience and scope from the route table)
  A->>A: client allowed, source active, scopes intersected, lifetime capped
  A-->>G: internal JWT (one audience, act=api-gateway, at most 120 s)
  G->>S: mTLS + Bearer internal JWT (external credential dropped)
  S->>S: validators + caller certificate + ownership rules
  S-->>G: 200
  G-->>C: 200
```

## 3. Tokens and policy

| Token | Subject | Audience | Lifetime | Notes |
|-------|---------|----------|----------|-------|
| External user / machine | `usr_…` / client id | `gateway-api` | 300 s | No refresh token (SPA); only the Gateway accepts it |
| Internal user / machine | same subject | exactly one service | ≤ 120 s, never beyond the source | `act` = who acts; no refresh token; accepted by one service only |
| PAT | owner | introspected by the Gateway | default 30 days, maximum 90 | `pat_<id>_<secret>`, keyed hash stored, shown once, never `pat:manage` |

Policy tables (scopes, clients, exchange, routes): [`docs/architecture/matrices.md`](docs/architecture/matrices.md). Claims: [`docs/architecture/token-claims.md`](docs/architecture/token-claims.md).

## 4. Prerequisites

| Need | Notes |
|------|-------|
| Docker with Compose v2, about 8 GB memory | Everything else (Java 21, Maven, Node, Playwright) runs in containers |
| `curl`, `jq`, `python3`, `openssl` | Command-line demos and `scripts/verify-examples.sh` only |
| `sudo` once | `/etc/hosts` entry, browser use only |
| Free host port 8443 | One HTTPS listener serves UI, APIs, Authorization Server, and Keycloak routes |

## 5. Quick start

```bash
echo '127.0.0.1 auth.uagp.test app-a.uagp.test app-b.uagp.test bff.uagp.test idp.uagp.test' | sudo tee -a /etc/hosts   # once
scripts/build.sh      # Maven build, unit tests, WARs, images (first run: several minutes)
scripts/start.sh      # creates .env and certificates, starts, returns when every service is healthy (no fixed sleeps)
scripts/demo.sh core  # the command-line demonstration, in order
```

Open **https://app-a.uagp.test:8443**. The browser warns about the development CA until you trust `infrastructure/certificates/out/public/server-ca.pem` (optional). Setup generates local secrets into the Git-ignored `.env`. For an existing checkout, `scripts/start.sh` refreshes server certificates that need new DNS names using the existing development CA.

## 6. Validate every capability

Run `scripts/start.sh` first. "Expect" is what a correct system does; each row names the automated test that asserts the same thing.

| # | Capability | Do this | Expect | Automated test |
|---|-----------|---------|--------|----------------|
| 1 | Local PKCE sign-in, token kept in memory | Browser: app-a, sign in as `alice` | Status page shows role and scopes; dev tools storage holds no token | `LocalSignInIT`, `TokenExposureIT` |
| 2 | Federated SSO | Sign in with "upstream provider" as `erin` | Signed in as a mapped local user | `FederatedSignInIT`, `FederationIT` |
| 3 | SSO across apps | Open app-b after app-a | No password prompt | `CrossApplicationSsoIT` |
| 4 | Client credentials | `scripts/demo.sh machine` | 200 for published reports; 404 for a private one; 403 for a write and for Service A | `ClientCredentialsIT`, `MachineAccessIT` |
| 5 | PAT create, use, scope limits | `scripts/demo.sh pat` | PAT and OAuth answers identical; PAT write 403; PAT managing PATs 403 | `PatManagementIT`, `PatOAuthParityIT` |
| 6 | PAT revocation | `scripts/demo.sh negative` | PAT 200, then 401 after revoke | `PatAuthenticationIT` |
| 7 | Refusals | `scripts/demo.sh negative` | Garbage, altered, ID-token and wrong-PAT credentials 401; viewer, PAT and non-admin writes 403; spoofed `X-User-Id` ignored; unregistered redirect 400 | `GatewayErrorsIT`, `HeaderSanitizationIT`, `ResourceServerRejectionIT` |
| 8 | Token exchange policy | `scripts/test.sh --suite private` | External clients, wrong audience, extra scope all refused | `ExchangePolicyIT` |
| 9 | Delegation and machine calls | Browser: app-a, Projects, "Generate report"; as `carol` "Rebuild reports" | Report shows service-a acting on your behalf; rebuild says no person involved | `DelegationIT`, `MachineCallIT`, `ServiceCrossAudienceIT` |
| 10 | Private network and mTLS | `scripts/demo.sh mtls`; `scripts/check-boundary.sh` | No cert, rogue CA, expired cert refused at the handshake; wrong identity 401/403; only Gateway port 8443 published | `MutualTlsIT`, `NetworkBoundaryIT` |
| 11 | Fail closed | `scripts/test-outage.sh` | 503 while the Authorization Server is down; recovery after restart | `AuthorizationServerOutageIT` |
| 12 | No credential leaks | `scripts/scan-logs.sh` | "LOG SCAN PASSED" (scanner proven by planted values) | `CredentialLeakScanIT` |
| 13 | Executable documentation | `scripts/verify-examples.sh` | 13 of 13 documented curl calls return the documented status | (the script) |
| 14 | Optional modes | section 7 | each mode's demo output | mode passes of the gate |

Guided versions with real output: [`docs/demo/`](docs/demo/README.md). Reviewer path with troubleshooting: [`docs/demo-walkthrough.md`](docs/demo-walkthrough.md).

## 7. Optional modes

Each is a switch; default is all off. Switching restarts only what must change.

| Mode | Start | Demonstrate | What changes |
|------|-------|-------------|--------------|
| **BFF** | `UAGP_BFF=true scripts/start.sh` | `scripts/demo.sh bff` and https://bff.uagp.test:8443 | The Gateway is the OAuth client; the browser holds only an HttpOnly `__Host-` cookie; CSRF enforced; no token in the browser |
| **Certificate binding** | `UAGP_BINDING=true scripts/start.sh` | `scripts/demo.sh binding` | Internal tokens carry `cnf.x5t#S256`; another key pair with the same identity is refused (403) |
| **Token cache** | `UAGP_CACHE=true scripts/start.sh` | `scripts/demo.sh cache` | Exchange avoided on repeat calls (200 to 0 exchanges, about 1 to 2 ms saved here); revocation is as fast as without the cache because the source is revalidated each time |

Combining modes was never run as its own pass.

## 8. Automated tests

```bash
scripts/test.sh --suite unit        # Maven unit and component tests, all modules
scripts/test.sh --suite ui          # Angular production build and unit tests
scripts/test.sh --suite security    # static rules, scanners, security-focused integration classes
scripts/test.sh --suite browser     # Playwright (Chromium) against the running stack
scripts/test.sh --phase 9           # the whole gate in four configurations (about 12 minutes)
```

Last full gate (2026-12-09, after remediation): exit 0 in 11 min 31 s. Per configuration (defaults, binding, BFF, cache): public 76, private 25, cross 45, browser 48 (skips are the cases of other modes); Maven starter 50, Authorization Server 188, Gateway 58, Service A 30, Service B 13; UI 27. Requirement-to-test mapping: [`docs/architecture/traceability.md`](docs/architecture/traceability.md); every run and defect: [`docs/test-evidence.md`](docs/test-evidence.md); per use case: [`docs/verification-report.md`](docs/verification-report.md).

## 9. Scripts

| Script | Purpose |
|--------|---------|
| `build.sh` | Maven build, tests, WARs, images (`SKIP_IMAGES=1` for Maven only) |
| `start.sh`, `stop.sh` | Start (health-check readiness) and stop (data kept) |
| `certs.sh` | Generate or list development certificates (`--renew`) |
| `reset.sh` | Delete volumes, certificates, `.env` (`--all` also build output) |
| `test.sh` | All suites above |
| `demo.sh core\|certs\|discovery\|machine\|pat\|mtls\|negative\|binding\|bff\|latency\|cache\|token` | Demonstrations |
| `verify-examples.sh` | Runs `specs/001-unified-auth-gateway/contracts/curl-examples.md` as written |
| `scan-secrets.sh`, `scan-logs.sh` | Committed-secret scan; credential scan of all container logs (both self-tested) |
| `check-docs.sh`, `check-versions.sh`, `check-compose.sh`, `check-boundary.sh` | Documentation consistency, version policy, Compose and port checks |
| `gen-verification-report.sh` | Regenerates `docs/verification-report.md` |

## 10. Users, clients and URLs

Passwords are generated into `.env` (`USER_*_PASSWORD`, `KC_USER_*`).

| Login | Role | Note |
|-------|------|------|
| `alice`, `bob` | USER | Own the demo projects |
| `victor` | VIEWER | Read-only |
| `carol` | ADMIN | Administrator operations |
| `dana` | USER, **disabled** | Sign-in fails |
| `erin`, `frank` (Keycloak) | via federation | Upstream sign-in |

| URL | What |
|-----|------|
| https://app-a.uagp.test:8443 | App A, SPA mode |
| https://app-b.uagp.test:8443 | App B (SSO with A) |
| https://bff.uagp.test:8443 | BFF mode (when enabled) |
| https://auth.uagp.test:8443 | Authorization Server: `/.well-known/openid-configuration`, `/oauth2/jwks` |
| https://idp.uagp.test:8443 | Keycloak |

OAuth clients: `spa-app-a`, `spa-app-b` (public, PKCE), `gateway-bff` (confidential), `external-automation-client` (client credentials), `api-gateway`, `service-a`, `service-b` (mutual TLS). Matrix: [`docs/security/client-registration-matrix.md`](docs/security/client-registration-matrix.md).

## 11. Security status

* **Independent-style review** ([`docs/security/independent-security-review.md`](docs/security/independent-security-review.md)): no Critical or High finding; decision **PASS WITH CONDITIONS** for the architecture; **not production ready**. Written by the same assistant that wrote most of the code, so a human independent review is still needed.
* **Resolved after review:** IR-02, a service-defined `JwtDecoder` bean could drop the starter's validators; now every service decoder is wrapped (regression test `ServiceDefinedDecoderTest`).
* **Accepted, not fixed:** IR-01 (both services share one JVM, so a compromised service can use the other's key), IR-03 (an issued internal token works for up to 150 s after revocation), IR-04 (a stolen SPA token can create a long-lived PAT; step-up would be a new requirement). Lower findings stay open.
* Other known limits: no rate limiting, development CA and one signing key without rotation, in-memory sessions and cache, AC-077 partial, combined modes untested. Full list: [`docs/security/known-limitations.md`](docs/security/known-limitations.md); backlog: [`docs/production-hardening-backlog.md`](docs/production-hardening-backlog.md).

## 12. Alternatives to certificates, and how to keep routing secure

This section describes design options beyond the mTLS configuration on `main`, which uses two development CAs. See [Implementation branches](#implementation-branches) for the tested HTTP and Gateway-only TLS variants, and [`docs/security/certificate-trust-model.md`](docs/security/certificate-trust-model.md) for the mTLS trust model.

### 12.1 What the certificates do today, and what must be replaced

| Job today | Property it gives | If you drop certificates you must still provide |
|-----------|-------------------|--------------------------------------------------|
| Server TLS certificates | Clients know they reach the real Gateway, Authorization Server and Tomcat; traffic is encrypted | Encrypted transport and server authenticity. TLS itself cannot be removed; only *who issues and renews* the certificate can change |
| Workload (client) certificates | The Authorization Server and the services know **which workload** is calling, independent of anything the caller claims (SEC-004) | An authenticated caller identity that is not just a claim inside the token |
| Certificate-bound tokens (`cnf`) | A stolen internal token is useless to another holder | Proof of possession per request, or very short lifetimes |
| Private network (backend not published) | Unreachable from outside | Same isolation; this part never depended on certificates |

### 12.2 Options per job

**A. Server TLS without hand-managed certificates**

| Option | How | Trade-off |
|--------|-----|-----------|
| Automatic issuance (ACME, an internal CA service, a cloud certificate manager) | Gateway and Authorization Server get public-name certificates automatically and renew them | You still have certificates, but no manual work and no custom CA |
| Terminate TLS at a load balancer or ingress | The edge holds the certificate; backends stay on the private network | Traffic behind the edge is plain unless re-encrypted; everything behind it must be strictly isolated |
| Service mesh | The mesh encrypts every hop with short-lived certificates it rotates | Certificates exist, but applications never see them |

**B. Caller identity between workloads (replaces client certificates)**

| Option | How it works | Strength | Trade-off |
|--------|--------------|----------|-----------|
| `private_key_jwt` client authentication (RFC 7523) | Each workload signs a short JWT with its own private key; the Authorization Server holds only the public key and registers it per client | Strong; no shared secret, no CA, no expiry chain | You manage key pairs (but not certificates). The Gateway and services need a place to keep the private key |
| Platform workload identity | Kubernetes projected service-account tokens or cloud IAM identity, verified through OIDC federation or the platform's token review | Strong; no keys to handle | Tied to one platform |
| Service mesh identity (SPIFFE/SPIRE, Istio, Linkerd) | The sidecar authenticates the peer and passes the verified identity to the app | Strong, automated rotation | Adds a mesh to operate; the app must trust identity only from its own sidecar |
| Client secret (`client_secret_basic`) | Shared secret per client | Weak: a leaked secret works from anywhere | Simplest; acceptable only for low-risk clients (the POC already uses it for the BFF and the automation client) |
| Network policy only | "Whoever can reach the port is allowed" | Weakest: identity is location | Do not use as the only control |

**C. Binding tokens to the caller (replaces `cnf`)**

| Option | How | Trade-off |
|--------|-----|-----------|
| DPoP (RFC 9449) | The caller signs each request with a key it holds; the token carries that key's thumbprint | No certificates needed; requires clients to implement DPoP and services to verify the proof and track replays |
| Mesh-supplied identity | The mesh proves which workload presents the token | Needs the mesh |
| Short lifetimes only | Keep internal tokens to tens of seconds | Narrows the window but does not stop replay inside it |

### 12.3 Two recommended designs

```mermaid
flowchart LR
  subgraph A["Design A: mesh (certificates exist but are automatic)"]
    GA[Gateway + sidecar] -->|mesh mTLS, SPIFFE identity| SA[Services + sidecars]
    GA -->|mesh mTLS| ASA[Authorization Server]
  end
  subgraph B["Design B: no certificates between workloads"]
    GB[Gateway] -->|TLS from an automatic CA<br/>private_key_jwt to exchange<br/>DPoP-bound internal token| SB[Services]
    GB -->|TLS + private_key_jwt| ASB[Authorization Server]
  end
```

* **Design A (usually the production answer).** Keep the architecture exactly as it is, but let a mesh issue and rotate the workload certificates. The application code loses its keystore handling; the services read the peer identity from the mesh (and must accept it only from the local sidecar). This keeps SEC-004 (identity from the authenticated connection) true.
* **Design B (no certificates between workloads).** Register each workload with a public key (`private_key_jwt`) at the Authorization Server; send the internal token as a DPoP-bound token and have each service verify the proof, so the caller identity comes from a signature that the *service itself* checks, not from a claim. Server TLS still needs ordinary certificates, but from an automatic CA.

### 12.4 How to keep routing secure without certificates

Routing safety in this POC does **not** come from certificates alone; these controls carry over unchanged:

1. **Fixed destinations.** The route table fixes scheme, host, path prefix and audience; the caller supplies only the path (`RouterConfig`, `RouteTable`). No caller-controlled URL, `resource` parameter or `Host` override reaches the proxy.
2. **Deny by default.** A request is routed only if method, path, mechanism, principal type and every scope match a route; anything else is refused (`RouteAuthorizationManager`).
3. **Network isolation.** Keep services and the private listener on an internal network or behind a Kubernetes `NetworkPolicy` that allows only the Gateway (and Service A to Service B and the Authorization Server). Publish only the Gateway, which proxies the browser-facing Authorization Server and identity provider routes.
4. **Header allow-list.** Forward only the listed headers and replace `Authorization` with the internal token; never forward cookies, forwarded-for or identity headers (`HeaderAllowlist`).
5. **One audience per token, checked by each service**, plus the allowed-caller list and the `act` check. With certificates gone, make the allowed-caller check use the *authenticated* identity from B or the mesh.
6. **Short lifetimes and revalidation.** Internal tokens of at most 120 s and a source check on every request (and on every cache hit) stay as they are.
7. **Fail closed.** If the identity of a caller cannot be established, refuse; never fall back to trusting the claims.

### 12.5 What would change in this repository

| Area | Change for Design B (sketch) | Files today |
|------|------------------------------|-------------|
| Exchange client authentication | `tls_client_auth` becomes `private_key_jwt`; register each workload's public key (JWK set) | `authorization-server/.../clients/ClientRegistrationSeeder.java`, `application.yaml` clients |
| Gateway and Service A exchange clients | Sign a client assertion instead of presenting a certificate | `api-gateway/.../exchange/TokenExchangeClient.java`, `sample-service-a/.../delegation/DelegationClient.java` |
| Private listener | No longer needs `need-client-auth`; still keep it private by network policy | `authorization-server/.../config/PrivateListenerConfig.java` |
| Service caller check | Replace the certificate-DN comparison with the verified DPoP proof or mesh identity | `internal-security-starter/.../CallerAuthorizationManager.java` |
| Token binding | `cnf.x5t#S256` becomes `cnf.jkt` (DPoP) | `InternalTokenCustomizer`, `InternalTokenValidators` |
| Tomcat | Remove `certificateVerification="required"` only if an equivalent caller proof exists | `infrastructure/tomcat/server.xml` |
| Tests | Replace the mTLS and binding suites with equivalent negative cases (no proof, wrong key, replayed proof, wrong identity) | `MutualTlsIT`, `CertificateBindingIT`, `ExtendedCertificateIT`, `scripts/demo.sh mtls`, `binding` |

Whatever you choose, keep the same negative tests: a caller with no proof, a caller with a valid proof for the *wrong* identity, a replayed token or proof, and an unregistered workload must all be refused, and a token must never be accepted on the strength of its own claims alone.

## 13. Cleanup and troubleshooting

```bash
scripts/stop.sh                 # stop, keep data
scripts/reset.sh                # stop and delete data, certificates, .env
scripts/reset.sh --all          # also build output
```

Common issues: `Could not resolve host` (the `/etc/hosts` line); `SSL certificate problem` (use `--cacert infrastructure/certificates/out/public/server-ca.pem`, never `-k`); port in use (free host port 8443); `503` from the Gateway (Authorization Server down: `docker compose up -d --wait authorization-server`); `404` on the BFF host (start with `UAGP_BFF=true`). More: [`docs/demo-walkthrough.md`](docs/demo-walkthrough.md#troubleshooting).

## 14. Documentation map

| Area | Where |
|------|-------|
| Architecture, diagrams, extension guide | [`docs/architecture/`](docs/architecture/README.md) |
| Security design, matrices, threat model, review, limitations | [`docs/security/`](docs/security/README.md) |
| Demonstrations | [`docs/demo/`](docs/demo/README.md) |
| Migrating an existing deployment | [`docs/migration/`](docs/migration/README.md) |
