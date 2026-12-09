# Threat Model

**Assets**: signing key, PAT hash key, workload keys, tokens, PATs, sessions, business data.
**Trust boundaries**: internet → `edge`; `edge` → `backend`; browser origin → server; one WAR →
another (weak, see T14). **Assumed trusted**: the developer machine and Docker engine.

| # | Threat | Controls | Verified by | Residual risk |
|---|--------|----------|-------------|---------------|
| T1 | Credential theft (token, PAT, secret) | TLS everywhere; PAT shown once and HMAC-stored; PAT scopes bounded by the creating token; no credential logging; short lifetimes; revocation | AC-008, 046, 048, 059, 072 | A stolen PAT works until revoked or expired; no anomaly detection |
| T2 | Internal token replay | 120 s, single audience; mTLS; presenter must match `client_id`; optional `cnf` binding | AC-034, 035, 064 | **Unbound mode:** replay within the same workload identity until expiry (bearer over mTLS). **Bound mode (Phase 6, verified):** a token presented with another key pair, even of the same identity, is refused (403); another workload is refused in both modes. Residual: a thief who holds the legitimate private key and certificate; the 120 s lifetime; and, because both services share one JVM (ADR-0013), the key material of one is reachable from the other |
| T3 | Privilege escalation through exchange | Own provider: five-way intersection, no silent narrowing, delegable-only scopes, role checks | AC-013, 015, 037, 063 | A mistake in policy configuration; covered by matrix-driven tests |
| T4 | Token confusion (ID, external, upstream, PAT used as internal) | `typ`, `aud`, `token_use` checks; upstream tokens never leave the Authorization Server | AC-017, 022–025, 029 | Low |
| T5 | Cross-audience access | Exactly one audience; per-service audience validation | AC-020, 021, 068 | Low |
| T6 | Spoofed identity or forwarding headers | Header allowlist; services use only the token; no forwarded certificate headers | AC-030 | A new header added to the allowlist without review |
| T7 | Direct service access | `backend` is internal; no published port; mTLS required | AC-033, 034 | Host or Docker compromise |
| T8 | Malicious target selection | Fixed destinations and audiences from the route table; `resource` rejected; unlisted paths denied; path normalization by Spring Security's firewall | AC-050 | Low |
| T9 | CSRF | Bearer routes ignore cookies; CSRF tokens on BFF and login. `SameSite` alone is not enough because the app and auth hosts are same-site | AC-041, 042 | Low |
| T10 | XSS in a browser app | Angular escaping; Content-Security-Policy; tokens in memory only; BFF mode keeps tokens server-side | AC-040, 046 | Injected script can still call APIs as the user while the page is open, and can create a PAT only within that token's scopes (FR-009) |
| T11 | Session misuse (fixation, reuse after logout) | Session ID change at login (observed once in the Phase 9 review; no test asserts it); `__Host-` cookies; `Secure`, `HttpOnly`, `SameSite=Lax`; logout invalidates | AC-053 | In-memory sessions only |
| T12 | Revocation delay | Source checked on every request; delegation rechecks source; documented 150 s window | AC-054, 066 | Already issued internal tokens live until expiry |
| T13 | Compromised downstream service | No signing key or PAT access; audience limits; delegation only on listed paths; machine scope limited | AC-037, 039 | A compromised Service A can use every user token it receives, within delegable scopes, until expiry |
| T14 | Compromised WAR reading its neighbour | Distinct certificates and audiences | none | **Not mitigated**: one JVM; separate processes are required in production |
| T15 | Authorization Server outage or slowness | Fail closed, 5 s timeouts, no stale reuse without a source check | AC-045, 071 | Availability is a single point of failure by design |
| T16 | Account confusion in federation | `(iss, sub)` only; no email linking; upstream roles ignored | AC-067 | Upstream provider compromise |
| T17 | Code interception or injection | PKCE `S256`, exact redirects, `state`, `nonce`, single-use codes | AC-001, 002 | Low |
| T18 | Cache cross-over | Credential fingerprint in the key; introspect first | AC-044 | Low |
| T19 | Brute force and flooding | High-entropy PATs; password hashing | — | **No rate limiting or lockout** (backlog) |
| T20 | Development secrets leaking into use | Generated, git-ignored, labelled; repository scan | AC-059 | Developer copies them elsewhere |


## Phase 7 and 8 additions (2026-12-09)

| # | Threat | Mitigation | Verified by | Residual |
|---|--------|------------|-------------|----------|
| T20 | Token theft by script injected into the page (BFF vs SPA) | BFF: no token or refresh token in the browser, session cookie HttpOnly. SPA: strict CSP, tokens in memory only, 300 s lifetime | `BffBrowserIT`, `TokenExposureIT` | XSS can still act through the session in BFF mode, and can read the in-memory token in SPA mode while the page is open |
| T21 | Cross-site request forgery against the session API | `X-XSRF-TOKEN` must equal the `XSRF-TOKEN` cookie; SameSite=Lax session cookie; the bearer API reads no cookie | `BffChainTest`, `BffSessionIT`, `BffBrowserIT` | A subdomain takeover of a sibling host cannot set the `__Host-` session cookie, but could set a non-prefixed cookie such as XSRF-TOKEN (double-submit weakness); mitigated by the cookie being compared with a header the attacker origin cannot set |
| T22 | Cache serves a token to the wrong caller or after revocation | Per-request source revalidation; keyed fingerprint, subject, audience, scopes, current-permissions hash, actor, certificate context; expiry 10 s before the token; fail closed | `TokenCacheTest`, `TokenCacheIsolationIT`, `CacheRevocationIT`, `CacheDependencyFailureIT` | An internal token already handed to a service stays valid until it expires (at most 120 s) |
| T23 | Credentials in logs | Redacting converter on every message, event logger redaction, query-free access logs, post-run scan of every container log | `RedactingMessageConverterTest`, `scripts/scan-logs.sh` in every gate pass | A credential in a log of a component this scan cannot parse (a binary or encrypted field) |
| T24 | Metrics reveal people or credentials, or are a door | Fixed tag values only; metrics behind the operations credential; every other actuator endpoint disabled | `MetricsTest`, `ManagementEndpointsIT`, `ServiceMetricsIT` | The operations credential is a shared secret in the environment |
