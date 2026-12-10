# Architecture Diagrams

All diagrams are Mermaid and render on GitHub and in most Markdown viewers. Names match the code and the Compose file.

## 1. Component diagram

```mermaid
flowchart TB
  subgraph clients[Callers]
    SPA[Angular SPA<br/>app-a, app-b<br/>PKCE, token in memory]
    BFFUI[Same SPA in BFF mode<br/>session cookie only]
    CLI[Scripts<br/>PAT or client credentials]
  end
  subgraph gw[api-gateway: Spring Cloud Gateway Server MVC]
    EXT[External credential validation<br/>JWT or PAT introspection]
    POL[Route policy<br/>scopes, principal, mechanism]
    XCH[Exchange client<br/>RFC 8693 over mTLS]
    CCH[Optional token cache]
    BFFC[Optional BFF<br/>session, CSRF, refresh]
    AUD[Audit events, metrics]
  end
  subgraph as[authorization-server: Spring Authorization Server]
    OIDC[Sign-in, PKCE, discovery, JWKS]
    FED[Federation to Keycloak<br/>maps iss and sub to a local user]
    PAT[PAT API and store<br/>HMAC-hashed]
    EXA[Token exchange and<br/>internal client credentials]
    ID[Identity API<br/>users, roles, PAT admin]
  end
  subgraph svc[Tomcat 11, shared JVM]
    SA[service-a.war<br/>projects]
    SB[service-b.war<br/>reports]
    ST[internal-security-starter<br/>validation only]
    SA --- ST
    SB --- ST
  end
  KC[Keycloak<br/>upstream IdP]
  SPA --> OIDC
  SPA --> EXT
  BFFUI --> BFFC
  CLI --> EXT
  BFFC --> EXT
  EXT --> POL --> CCH --> XCH
  XCH --> EXA
  EXT -->|PAT introspection| PAT
  POL -->|business calls, internal JWT| SA
  POL -->|business calls, internal JWT| SB
  POL -->|PAT management| ID
  FED --> KC
  SA -->|delegation, machine token| EXA
  ST -->|JWKS| OIDC
```

Rule of thumb: **only** the Authorization Server signs tokens or knows PATs; **only** the Gateway sees external credentials; services run `internal-security-starter` and validate internal tokens.

## 2. Deployment diagram

```mermaid
flowchart LR
  subgraph host[Docker host]
    direction LR
    subgraph edge[network: edge]
      GW[api-gateway<br/>8443 published]
    end
    subgraph backend[network: backend, internal]
      ASPUB[authorization-server<br/>9000 private network]
      KC[keycloak<br/>8444 private network]
      TC[tomcat<br/>8443 not published]
      ASPRIV[authorization-server<br/>9443 private listener]
    end
    CERTS[(certs volume<br/>one-shot generator)]
  end
  GW --- backend
  ASPUB --- ASPRIV
  Browser((Browser or curl)) -->|8443| GW
  GW -->|HTTPS: auth host| ASPUB
  GW -->|HTTPS: idp host| KC
  GW -->|mTLS| TC
  GW -->|mTLS| ASPRIV
  TC -->|mTLS| ASPRIV
  CERTS -.->|each container mounts only its own keys| GW
```

Management ports (9001) are not published. Test runners (`tests-public`, `tests-private`, `tests-cross`) attach to `edge`, `backend`, or both, to reach exactly what each suite is allowed to reach.

## 3. Sequence: OAuth 2.0 Authorization Code with PKCE (local user)

```mermaid
sequenceDiagram
  participant B as Browser (SPA)
  participant A as Authorization Server
  participant G as Gateway
  B->>B: create code_verifier, S256 challenge, state, nonce
  B->>A: GET /oauth2/authorize (client_id, redirect_uri, scope, challenge, S256, state, nonce)
  A-->>B: redirect to /login (no session yet)
  B->>A: POST /login (username, password, CSRF token)
  A->>A: authenticate, create central session
  A-->>B: redirect to redirect_uri?code=...&state=...
  B->>B: check state
  B->>A: POST /oauth2/token (code, code_verifier, no secret)
  A->>A: verify S256, redirect, single use code
  A-->>B: access token (aud gateway-api, 300 s), ID token (nonce), no refresh token
  B->>B: check ID token nonce, keep tokens in memory
  B->>G: GET /api/projects (Bearer access token)
```

A missing or wrong verifier, an unregistered redirect, a reused code and a changed state or nonce are all refused (see `PkceFlowIT`, `LocalSignInIT`).

## 4. Sequence: federated single sign-on

```mermaid
sequenceDiagram
  participant B as Browser (app-a)
  participant A as Authorization Server
  participant K as Keycloak
  B->>A: authorize (PKCE S256, state, nonce)
  A-->>B: login page with "sign in with upstream provider"
  B->>A: choose upstream
  A->>K: OIDC authorization request (its own PKCE, state, nonce)
  K->>K: user signs in
  K-->>A: code
  A->>K: token request (back channel, client secret)
  A->>A: validate upstream ID token, map (iss, sub) to a local user, discard upstream tokens
  A-->>B: its own authorization code, central session
  B->>A: token (code + verifier)
  A-->>B: local access token and ID token
  Note over B,A: app-b later sends the browser to /authorize, the central session answers, no password prompt
```

Upstream tokens never leave the Authorization Server. A second application obtains its own tokens silently while the central session lasts (`CrossApplicationSsoIT`).

## 5. Sequence: PAT creation and use

```mermaid
sequenceDiagram
  participant U as User (interactive token)
  participant G as Gateway
  participant A as Authorization Server
  participant S as Service A
  U->>G: POST /api/pats (name, scopes, expiry), Bearer user token
  G->>A: exchange for aud=identity-api (carries the user's grantable scopes)
  A-->>G: internal identity-api token
  G->>A: POST /api/pats on the private listener
  A->>A: scopes must be within token and current role, store HMAC(secret)
  A-->>G: PAT value (shown once)
  G-->>U: 201 with pat_<id>_<secret>
  Note over U,S: later, from a script
  U->>G: GET /api/projects, Bearer pat_...
  G->>A: introspect (Gateway client only)
  A-->>G: active, subject, scopes (current), reference
  G->>G: route policy
  G->>A: exchange (subject_token_type = PAT URN)
  A->>A: validate the PAT again, intersect scopes
  A-->>G: internal JWT (aud service-a, source_type pat)
  G->>S: forward with internal JWT only
```

A PAT cannot create PATs, cannot hold `pat:manage`, `identity:admin` or `report:system`, and fails immediately when revoked, expired, or when its owner is disabled.

## 6. Sequence: token exchange (OAuth access token to internal token)

```mermaid
sequenceDiagram
  participant C as Client
  participant G as Gateway
  participant A as Authorization Server (private port)
  participant S as Service B
  C->>G: GET /api/reports, Bearer external JWT
  G->>G: signature, iss, exp, typ=at+jwt, aud=gateway-api, token_use=external
  G->>G: route policy: scopes and principal type
  G->>A: POST /oauth2/token (mTLS as api-gateway)<br/>grant_type=token-exchange, subject_token, audience=service-b, scope=report:read
  A->>A: client allowed, audience allowed, source active and not revoked,<br/>principal enabled, scope = intersection, lifetime = min(120 s, source expiry)
  A-->>G: internal JWT (aud=service-b, act api-gateway, no refresh token)
  G->>S: GET /service-b/api/reports (mTLS as api-gateway, Bearer internal JWT)
  S->>S: certificate matches client_id and act.sub, signature, iss, aud, typ, token_use, scope
  S-->>G: 200
  G-->>C: 200
```

Refusals are explicit and never fall back to forwarding the original credential (`ExchangePolicyIT`, `GatewayErrorsIT`).

## 7. Sequence: user-delegated call (Service A to Service B)

```mermaid
sequenceDiagram
  participant G as Gateway
  participant SA as Service A
  participant A as Authorization Server
  participant SB as Service B
  G->>SA: POST /api/projects/{id}/generate-report (internal JWT aud=service-a)
  SA->>A: exchange (mTLS as service-a): subject = that JWT, audience=service-b, scope=report:generate
  A->>A: service-a may delegate to service-b only, source still valid, scope subset, expiry cap
  A-->>SA: JWT sub=user, aud=service-b, act={sub: service-a, act={sub: api-gateway}}
  SA->>SB: POST /api/reports/generate (mTLS as service-a)
  SB->>SB: caller is service-a, sub is the user, ownership and scope checked as the user
```

Delegation is one hop (A to B). Service B cannot delegate further, and a user token is never replaced by Service A's own authority.

## 8. Sequence: machine-to-machine

```mermaid
sequenceDiagram
  participant M as External automation
  participant G as Gateway
  participant A as Authorization Server
  participant S as Service B
  M->>A: POST /oauth2/token (client credentials, scope=report:read)
  A-->>M: external machine token (aud gateway-api, sub = client)
  M->>G: GET /api/reports, Bearer token
  G->>A: exchange, audience service-b, principal_type machine
  A-->>G: internal machine token (sub = client, act api-gateway)
  G->>S: forward
  Note over S: Background work inside the platform
  participant SA as Service A
  SA->>A: client credentials over mTLS, scope=report:system, audience=service-b
  A-->>SA: machine token (sub service-a, no act)
  SA->>S: POST /api/internal/reports/rebuild
```

`/api/internal/**` has no Gateway route and accepts only `report:system` machine tokens; a user token, even an administrator's, is refused.

## 9. Sequence: BFF mode

```mermaid
sequenceDiagram
  participant B as Browser (bff.uagp.test)
  participant G as Gateway (confidential client gateway-bff)
  participant A as Authorization Server
  B->>G: GET /bff/session
  G-->>B: {"authenticated": false, "mode": "bff"}
  B->>G: sign-in link /oauth2/authorization/uagp
  G-->>B: redirect to authorize (PKCE S256, state, nonce) and set a transient session
  B->>A: sign in (local or federated)
  A-->>B: redirect to /login/oauth2/code/uagp?code=...
  B->>G: callback
  G->>A: token request (client secret, verifier)
  A-->>G: access, ID and refresh tokens (kept server-side)
  G-->>B: Set-Cookie __Host-uagp-bff (Secure, HttpOnly, SameSite=Lax), new session id
  B->>G: POST /ui-api/projects (cookie + X-XSRF-TOKEN)
  G->>G: CSRF check, attach the server-side token to its own pipeline (as /api would)
  G-->>B: JSON only, never tokens
  B->>G: POST /bff/logout (CSRF)
  G->>A: revoke tokens, end session, one-time ticket for central logout
```

## 10. mTLS and certificate-binding diagram

```mermaid
flowchart TB
  subgraph pki[Two development CAs, generated locally]
    SCA[server CA<br/>signs server certificates,<br/>trusted by browsers and clients]
    WCA[workload CA<br/>signs client certificates,<br/>trusted only by workload listeners]
  end
  GWC[Gateway client cert<br/>DN: O=uagp, OU=workload, CN=api-gateway]
  SAC[Service A client cert<br/>CN=service-a]
  WCA --> GWC
  WCA --> SAC
  GWC -->|handshake 1: client cert verified against workload CA| TC[Tomcat 8443<br/>need-client-auth]
  GWC -->|handshake 2| ASP[Authorization Server 9443<br/>need-client-auth]
  SAC --> ASP
  TC --> CHK{{Starter checks:<br/>cert DN = client_id of the token<br/>and act.sub = api-gateway where required}}
  CHK --> BIND{{UAGP_BINDING=true:<br/>cnf.x5t#S256 equals SHA-256 of the connection certificate}}
```

Failure cases verified on a live stack: no client certificate, a certificate from another CA (`rogue`), an expired one, a wrong-DN one (`intruder`), a server certificate with the wrong hostname, and a certificate-bound token presented from a different certificate (`MutualTlsIT`, `CertificateBindingIT`, `ExtendedCertificateIT`).
