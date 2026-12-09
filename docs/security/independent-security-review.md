# Independent security review (adversarial, read-only)

Date: 2026-12-09. Subject: the Unified Authentication Gateway POC at the end of Phase 9. Instruction: review as an independent enterprise security architect, OAuth2/OIDC specialist and Spring Security engineer; do not assume tasks marked complete are correct; do not modify implementation code.

## Limits of this review (read first)

* **Independence is limited.** The reviewer is the same AI assistant, in the same working session, that wrote most of the implementation. It re-read the code adversarially and looked for gaps it had not tested, but it shares the blind spots of its own design. Treat this as a structured second pass, **not** as a review by an independent party. An actual independent review by a person who did not build the system is still required before anyone relies on these conclusions.
* **Method: static inspection first, then dynamic checks.** Source, configuration, Compose, Dockerfiles, Tomcat `server.xml`, scripts and tests were read. The dynamic checks were run **after** the clean-checkout gate had finished (so they could not disturb it), against the local POC only, on the clean copy's running stack: see "Dynamic verification" below. They were done with `curl` scripts and throwaway test classes that were deleted afterwards (no implementation code was changed, and no probe remains in either tree). Evidence that the existing controls work comes from the recorded runs in `docs/test-evidence.md`, not from this review.
* No implementation code was changed. Nothing external was touched.
* Scope read: Authorization Server (exchange, PAT, listener separation, clients, federation, signing key), Gateway (bearer chain, route authorization, header allow-lists, exchange client, PAT introspection, cache, BFF), starter (validators, caller check), both services (controllers, policies), `docker-compose.yml`, `infrastructure/tomcat/server.xml`, test sources.

## Security acceptance decision

**PASS WITH CONDITIONS** (architectural acceptance of the POC).

The POC does demonstrate what it set out to: several external credentials (interactive OAuth token, PAT, client credentials, BFF session) are normalized by one Gateway into short-lived, single-audience internal tokens issued only by one Authorization Server, and services validate only those tokens. No Critical or High finding was identified. The conditions are:

| Condition | Finding | What is required |
|-----------|---------|------------------|
| C1 | IR-04 | Either mitigate (step-up for PAT creation) or record, in the final report, that a stolen SPA token can mint a 90-day PAT |
| C2 | IR-01, IR-02 | State in the final report that service-identity separation under a compromised WAR, and the starter's guarantee against a replaced `JwtDecoder` bean, are **not** demonstrated |
| C3 | IR-05 | Add the two missing negative tests (session fixation; encoded and dot-segment paths on `/api/**`) or mark the related claims "not verified" |

None of the conditions blocks architectural acceptance. All are about accuracy of claims or about items that production would have to close.

## Remediation status after Phase 10 (2026-12-09)

Triage rule: Critical and High findings, plus Medium findings that invalidate a mandatory requirement. There was no Critical or High finding. Each Medium finding was judged against the specification text.

| Finding | Severity | Status | Why, and evidence |
|---------|----------|--------|-------------------|
| **IR-02** service-defined `JwtDecoder` drops the starter's validators | Medium | **RESOLVED** | Defeated the guarantee stated by SEC-011 and ADR-0016 ("nothing disables validation"). Regression test `ServiceDefinedDecoderTest` was written first and **failed** against the old code (2 of 4 failing: wrong audience, issuer, token use, caller and expiry accepted by a signature-only and by a verify-nothing decoder), then passed 4 of 4 after `ValidatedJwtDecoderPostProcessor` wrapped every service decoder. All Maven module tests pass (starter 50, Authorization Server 188, Gateway 58, Service A 30, Service B 13) and the full gate passed in four configurations (exit 0, 11 min 31 s) with the security suite and curl examples. SEC-011, AC-085, ADR-0016, plan and the configuration contract were amended. Nothing was removed or weakened |
| IR-01 shared JVM exposes Service A's client key and the keystore secret | Medium | **ACCEPTED** (not remediated) | FR-033 mandates both services in one external Tomcat and the specification says certificates "demonstrate the identity model, but they are not isolation". Cannot be closed inside that design; closes only with separate processes. Backlog item 1 |
| IR-03 issued internal tokens unrevocable for up to 150 s | Low | **ACCEPTED** | Documented and required as SC-005 and FR-017's window; reproduced, as designed |
| IR-04 a stolen SPA token can create a 90-day PAT | Medium | **ACCEPTED RISK, owner decision needed** | FR-009 and FR-012 are met (an interactive token with `pat:manage` is required). Step-up authentication would be a new requirement, so it was not added. Backlog item 25 |
| IR-05 no test for session fixation or encoded-path variants | Low | **OPEN** (behaviour observed correct once) | Not a requirement violation. T11 in the threat model now says "observed, not asserted by a test" |
| IR-06 no PAT cap, `last_used` write per request | Low | **OPEN** | Production concern; backlog items 2 and 26 |
| IR-07 to IR-12 | Informational | **OPEN** | Recorded; no mandatory requirement affected |

**Acceptance decision after remediation: PASS WITH CONDITIONS stands.** Condition C2 is half met (IR-02 is closed and its guarantee is tested; IR-01 remains stated as a limitation); C1 (IR-04) needs an owner decision; C3 (IR-05 tests) is open. No finding blocks architectural acceptance. Production readiness: unchanged, **NOT ready**.

## Production-readiness assessment (separate)

**NOT production ready, and not close.** A successful architectural demonstration is not evidence of production readiness. Blocking categories (all already listed in `known-limitations.md` and the hardening backlog, restated here because they are the reason): both services in one JVM with shared key material (IR-01); signing key generated into a local volume, one key for every token profile, no rotation (IR-09); no rate limiting, lockout or abuse detection (IR-06); internal tokens not revocable within 150 s (IR-03); in-memory sessions and cache, single instance; development CA, no certificate revocation or rotation; secrets in environment variables and a shared keystore password (IR-12); no container hardening, floating image tags (IR-10); no durable audit trail; no independent penetration test or reviewer sign-off (the requirements checklists remain open). Adding any of these to a production plan is substantial work.

## Dynamic verification (run 2026-12-09 after the gate, on the clean copy's stack)

| Check | What was done | Observed | Result |
|-------|---------------|----------|--------|
| IR-04 | Signed in as `alice` through the SPA flow (`scripts/demo.sh token alice`) and used only that access token to call `POST /api/pats` | **201**, PAT value returned, scopes `project:read project:write`, expiry 30 days (the default; up to 90 can be requested) | **Confirmed.** A token of the kind page script holds mints a long-lived credential. The PAT was revoked afterwards (204) |
| IR-02 | Throwaway starter test: service role with the starter on the classpath, plus an application-defined `JwtDecoder` bean (signature only). Then decoded a token with wrong issuer, audience and `token_use` | Context starts normally; the `platformSecurityFilterChain` is registered; the starter's `platformJwtDecoder` bean (with its validators) is **absent**; the effective decoder **accepted** the token | **Confirmed** at the decoder level. The certificate caller check is separate and still applies. Probe deleted |
| IR-03 | Created a PAT, exchanged it for an internal token, called Tomcat with the Gateway certificate (200), revoked the PAT, then retried | PAT at the Gateway: **401**. Replay of the issued internal token at Tomcat with the Gateway certificate: **200**. Same token presented by the `service-b` certificate: **403**. Delegation from the revoked source: **400** | **Confirmed**, as documented: revocation is immediate at the Gateway and for delegation, but an already issued token works until it expires. Another workload's certificate cannot reuse it. Probe deleted |
| IR-05b | 11 path variants on `/api/**` with a valid token (`%2e%2e`, `..;`, `//`, trailing slash, `%2f`, `;a=b`, `/./`, encoded traversal to an admin path, `%00`, `/API/...`, `/api/internal/...`) | 400 for the encoded, dot, double-slash, semicolon and NUL forms (rejected by the firewall); 403 for the trailing slash and for `/api/internal/...` (no route); **200 for `/API/projects`** | **No bypass.** The 200 is the public single-page-app shell (HTML, no data): without a credential `/API/projects` also returns the page, and `POST /API/projects` returns 404. Informational: case variants fall through to the static shell |
| IR-05a | BFF mode: compared the `__Host-uagp-bff` session cookie before and after sign-in (the pre-authentication anonymous request set none, and the `/oauth2/authorization` step set one) | Value before sign-in differs from the value after (hash prefixes `f0ff6f11d822` and `6a01e0e9ddd4`); signed in successfully | **Behaviour verified once by observation: session fixation is not possible.** The *test gap* (no assertion in the suite) remains |
| IR-01 | Read-only inspection of the Tomcat container (`id`, `ls -l /certs`, whether the password variable is set; value not printed) | User `tomcat` owns and can read `client-service-a.p12` (mode 644); `KEYSTORE_PASSWORD` is in the process environment | **Confirmed by inspection** (exploitation from a WAR not attempted) |
| IR-06 | Created 30 PATs with distinct names for one user | **30 of 30 created** (no per-user cap); all revoked afterwards | **Confirmed** (no cap). The `last_used` write per request was not measured |

## What was checked and held up (positive controls, by reading the code)

| Area | Observation | Where |
|------|-------------|-------|
| Exchange client authentication | Exchange requires an authenticated registered client holding the `token-exchange` grant; clients authenticate by certificate subject DN (`tls_client_auth`) | `ExchangeAuthenticationProvider.java:63-69`, `application.yaml` clients |
| Private listener | Decided by the connection's **local port**, never by a header or parameter; second connector requires a client certificate from the workload CA only; public listener answers 404 for `/api/**`, private for everything else | `ListenerGuard.java`, `PrivateListenerConfig.java` |
| Source revalidation | Subject token is resolved from the stored authorization (revoked/expired = not active), owner must be enabled, scopes are re-intersected with the **current** role permissions | `OAuthSubjectResolver.java`, `PatService.java` |
| Policy | Audience, scope, principal type and interactive-only rows from configuration; requests outside the policy are refused in full (never narrowed); `resource`, `actor_token`, several audiences refused | `ExchangePolicy.java`, `ExchangeAuthenticationConverter.java` |
| Lifetime | `min(now + 120 s, subject expiry)`; delegated token also capped by the internal token's own expiry; no refresh token | `ExchangeAuthenticationProvider.java:78-82` |
| Subject and actor | Delegated tokens keep the user as `sub` and nest `act` (service-a above api-gateway); delegation is one hop (`act` already nested is refused); the subject token must be addressed to the caller and obtained by the Gateway; machine tokens cannot be delegated | `InternalSubjectResolver.java`, `ExchangePolicy.java:35-41` |
| Claims from validated data only | Internal token claims come from the exchange decision, not from request values | `InternalTokenCustomizer.java` |
| Signing key | Only `SigningKeyStore` holds the private key; JWKS publishes the public part; PKCS#12 with owner-only permissions; the starter has no signing dependency | `SigningKeyStore.java` |
| PAT | 32 random bytes from `SecureRandom`; keyed HMAC-SHA-256 stored, never the value; constant-time compare; one HMAC whether or not the PAT exists; scopes limited to a fixed grantable set and to the creating token and the owner's current permissions; 90-day maximum; owner disabled or role change takes effect next request; only an interactive user token may manage PATs | `PatCodec`, `PatHasher`, `PatService`, `PatController` |
| Gateway mechanism selection | `pat_` prefix goes to PAT only and anything else to JWT only, with no fallback; two Authorization headers refused; query-string tokens off; introspection or exchange failure gives 503 (fail closed), not 401 or pass-through | `BearerChainConfig.java` |
| Route policy | Method, path, mechanism, principal type and every scope must match a route; no route means deny; destination host, path prefix and audience are fixed by configuration; `resource` and caller-supplied audience cannot reach the exchange | `RouteAuthorizationManager.java`, `RouterConfig.java`, `TokenExchangeClient.java` |
| Header hygiene | Request headers are an allow-list; `Authorization` survives only if the exchange step marked that exact value; response `Set-Cookie` and others dropped; `Location` only as a path | `HeaderAllowlist.java` |
| Validators | Gateway and services: RS256 only (decoder), `typ=at+jwt` (explicit validator, because the library check is turned off on purpose), issuer, timestamps, exactly one audience, `token_use`, allowed caller, required claims; certificate DN must equal the DN registered for `client_id`, `act.sub` must be that client, optional `cnf` thumbprint | `ExternalJwtValidators.java`, `InternalTokenValidators.java`, `CallerAuthorizationManager.java` |
| Workload transport | Tomcat: one HTTPS connector, `certificateVerification="required"`, workload-CA truststore, no HTTP/AJP, shutdown port disabled, error report off; containers run as non-root users; Tomcat and the private listener are not published | `server.xml`, Dockerfiles, `docker-compose.yml` |
| Business authorization | Ownership and visibility in the service (404 for invisible, 403 for visible but not allowed); owner always from the token subject; unknown JSON properties rejected; admin routes need scope **and** role; machine-only endpoint needs `report:system` **and** the machine identity `service-a` with no actor | controllers and policies of both services |
| Browser | PKCE `S256` required for public clients; exact redirect URIs; no secret in public clients; CORS exact origins, no credentials; BFF: confidential client, PKCE added, `__Host-` cookie, CSRF on for sessions (cookie repository plus SPA handler), JSON 401 instead of redirects, session token used for one request only and never stored back, one-time 60 s logout ticket, redirects only to fixed paths | `application.yaml`, `CorsConfig.java`, `BffChainConfig.java`, `BffTokenAuthenticationFilter.java`, `BffLogoutTickets.java` |
| Federation | Mapping only by `(issuer, subject)` from a trusted issuer; email never links accounts; upstream roles ignored; upstream tokens validated and discarded; a first sign-in creates a VIEWER | `FederatedIdentityService.java`, `FederationConfig.java` |
| Cache | Source revalidated **before** every lookup; key includes credential fingerprint, subject, audience, scopes, permission hash, actor and certificate context; entries leave 10 s before expiry; reads never extend life; failed exchanges stored nowhere | `CachingTokenExchanger.java`, `TokenCache.java` |

## Findings

Severity is for the POC's own claims. "Blocks acceptance" refers to architectural acceptance of the POC, not production.

### IR-01: A compromised WAR can use another workload's private key and the shared keystore secret

* **Severity**: Medium (POC); would be High in production.
* **Category**: Workload identity, isolation.
* **Location**: `docker-compose.yml` (tomcat service: `/certs` mount and `KEYSTORE_PASSWORD`), `infrastructure/tomcat/server.xml:15-17`, ADR-0013, threat T14.
* **Description**: Both WARs run in one JVM as one OS user. The container mounts Service A's client key (`client-service-a.p12`) and the password is in the environment, so code running as Service B can read both and present Service A's certificate to the Authorization Server (obtaining `report:system` machine tokens and delegation tokens) or to Tomcat.
* **Impact**: The "distinct certificate per service" control separates *mistakes*, not a *compromised* service. The service-to-service model proves identity separation only if each service runs in its own process or host.
* **Verification**: executed (read-only, value not displayed): inside the Tomcat container the one runtime user `tomcat` owns `client-service-a.p12` (mode 644) next to `server.p12` and both trust stores, and `KEYSTORE_PASSWORD` is set in the process environment (24 characters), so any code in that JVM, including Service B's WAR, can open Service A's client key. Loading it from a WAR was not attempted; the file and the password are both readable by that user.
* **Remediation**: Separate processes or hosts per service, each mounting only its own key; do not pass the shared password in environment; managed secrets. For the POC: state the limit in the final report (already in S-02 and T14).
* **Blocks architectural acceptance**: No (declared and documented). Condition C2.

### IR-02: The starter's validation can be dropped by defining a different `JwtDecoder` bean

* **Status: RESOLVED in Phase 10** (see the remediation table above). The text below describes the finding as reviewed, before the fix.

* **Severity**: Medium.
* **Category**: Resource-server integrity; authorization of the shared library.
* **Location**: `internal-security-starter/.../PlatformSecurityConfig.java:34` (`@ConditionalOnMissingBean(JwtDecoder.class)`), validators attached inside that bean (`:42`).
* **Description**: The issuer, audience, type, `token_use` and allowed-caller validators are installed on the starter's own decoder. If an application declares any other `JwtDecoder` bean, the starter's decoder backs off and its validators are not applied, while the starter's filter chain (which is registered for role `service`) still trusts whatever decoder exists. No property can disable validation (tested), but a bean can. SEC-011 and ADR-0016 are worded as "nothing disables validation" and hold for configuration, not for code.
* **Impact**: A service author (or a copy-pasted snippet) can accidentally ship a decoder that checks only the signature. The audience restriction, which is the cross-service control, is then gone for that service.
* **Verification**: executed as a throwaway test (see Dynamic verification). Method: add a `@Bean JwtDecoder` returning `NimbusJwtDecoder.withJwkSetUri(...)` to a service test configuration; a token with the wrong audience is then accepted by the decoder (the chain still applies the caller check, which is separate).
* **Remediation**: Register the validators as a decoder post-processor or wrap whatever `JwtDecoder` exists, so they always apply; or fail startup when the effective decoder lacks the validator chain; add a test that a custom decoder bean either gets the validators or stops startup.
* **Blocks acceptance**: No. Condition C2 (state the guarantee precisely).

### IR-03: Issued internal tokens are not revocable and replay is unconstrained within their lifetime

* **Severity**: Low (POC), Medium (production).
* **Category**: Token lifecycle, replay.
* **Location**: `InternalTokenCustomizer.java` (internal tokens are not persisted), `InternalTokenValidators.java` (no `jti` tracking).
* **Description**: Once issued, an internal token is valid for up to 120 s plus 30 s skew. Services do not check a revocation list or track `jti`. With binding off, any holder of the token that also holds a certificate with the right DN can replay it; with binding on, only the same certificate.
* **Impact**: A revoked credential still works downstream for up to 150 s after its last exchange. Documented as L1 and SC-005, so this is a recorded design choice, not a defect.
* **Verification**: executed (see Dynamic verification): after revoking the PAT the Gateway answers 401, but the issued internal token still returns 200 at Tomcat for the Gateway certificate, and 403 for another workload's certificate.
* **Remediation**: Shorter lifetime; binding on by default; optional introspection at services for sensitive operations; `jti` replay cache for non-idempotent operations.
* **Blocks acceptance**: No.

### IR-04: A stolen SPA access token can mint a 90-day PAT (persistence from a 300 s token)

* **Severity**: Medium.
* **Category**: Browser security, privilege persistence.
* **Location**: `application.yaml:55` (`spa-app-a` scopes include `pat:manage` and `identity:admin`), `PatController.java:35-43`, `PatService.java:46-52`.
* **Description**: In SPA mode the access token lives in JavaScript memory. If script runs in the page (XSS), the attacker can call `POST /api/pats` with that token and create a PAT valid for up to 90 days with all of the user's grantable scopes. `identity:admin` is also requested by the public client, so an administrator's session token can also change roles or disable users. The 300 s token lifetime, the strict CSP and the in-memory storage are the stated mitigations; BFF mode removes token theft but not XSS.
* **Impact**: Short-lived exposure becomes a long-lived credential. The PAT survives logout and the token's expiry (by design: "PATs survive logout").
* **Verification**: executed (see Dynamic verification): 201 with a PAT, 30-day expiry. Steps: `T=$(scripts/demo.sh token alice)`, then `curl --cacert … -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -d '{"name":"x","scopes":["project:read"]}' https://app-a.uagp.test:8443/api/pats`.
* **Remediation**: Require step-up for PAT creation and for `identity:admin` operations (a fresh interactive authentication, for example `auth_time` within a few minutes, or a second factor); or restrict `pat:manage` and `identity:admin` to the BFF client; show new PATs only after confirmation of the password; notify the user of PAT creation.
* **Blocks acceptance**: No. Condition C1.

### IR-05: Two security claims have no test (session fixation; path variants on `/api/**`)

* **Severity**: Low.
* **Category**: Test quality.
* **Location**: `docs/security/threat-model.md` T11 (claims "Session ID change at login", verified by AC-053), `RouteAuthorizationManager.java:34` (matches the raw request URI with a `PathPattern`) against the router's own path predicate in `RouterConfig.java`.
* **Description**: (a) No test in the repository asserts that the BFF session identifier changes at login (a search for fixation or session-id comparisons finds none; the BFF tests check cookie attributes and logout). A one-off observation (Dynamic verification) shows the identifier **does** change, so the behaviour is right and only the permanent test is missing. (b) Route authorization and routing each match the path, so differences in how they treat encoded or dot-segment forms would be a bypass class. `StrictHttpFirewall` rejects encoded slashes, periods and semicolons by default, and the route table fails closed for unmatched paths, so no bypass is expected, but only `StaticResourcesTest` exercises encoded paths, and not on `/api/**`.
* **Impact**: Claims marked verified are not backed by an assertion.
* **Verification**: (b) executed, no bypass found (see Dynamic verification); (a) executed once by observation. Commands: `curl --path-as-is --cacert … "https://app-a.uagp.test:8443/api/projects/%2e%2e/x"`, `/api/projects/..;/x`, `/api/projects//x`, `/api/projects/` should all be non-2xx; for (a) compare the `__Host-uagp-bff` cookie value before and after sign-in in `BffBrowserIT`.
* **Remediation**: Add both tests; or change T11 and AC-053 wording to "not separately verified".
* **Blocks acceptance**: No. Condition C3.

### IR-06: Write amplification and unbounded creation (no abuse limits)

* **Severity**: Low (POC; production concern).
* **Category**: Availability.
* **Location**: `PatService.java:75` (an `UPDATE` statement on every successful PAT validation; **corrected in Phase 10**: the statement is conditional, so the row itself is rewritten at most once per window, `PatRepository.touchLastUsed`, and `PatUnitTest.lastUsedIsUpdatedAtMostOncePerWindow` asserts it, so the write amplification originally described is overstated), `PatService.java:53` (name uniqueness is the only creation limit), `BffLogoutTickets.java:21` (tickets purged only when another is issued), no rate limiter anywhere.
* **Description**: Every authenticated PAT request issues a conditional `last_used` update (throttled to one row change per window, so mild); a user can create unlimited PATs under different names; an authenticated BFF user can issue many logout tickets within 60 s; sign-in, token and PAT validation are not throttled (known limitation L4).
* **Impact**: Resource exhaustion by an authenticated or unauthenticated caller; brute-force protection rests only on entropy.
* **Verification**: executed with 30 creations (see Dynamic verification): all accepted.
* **Remediation**: Per-user PAT cap; throttle `last_used` writes (for example once per minute); rate limits and lockout at the Gateway and Authorization Server.
* **Blocks acceptance**: No.

### IR-07: BFF endpoints are selected by the request's `Host` header

* **Severity**: Informational.
* **Category**: Routing assumptions.
* **Location**: `BffChainConfig.java:53` (`r.getServerName()`), `BffSessionController.java` (`requireBffHost`).
* **Description**: The Gateway serves several host names on one port and selects the BFF chains from the Host header. A caller can address `bff.uagp.test` paths on any connection. The `__Host-` cookie prefix, same-site cookies and CORS limit what a foreign origin can do, and the BFF host name is not secret, so no exploit was found.
* **Remediation**: Behind a production proxy, validate or overwrite `Host` (and `X-Forwarded-*`) at the edge; use separate listeners per host where possible.
* **Blocks acceptance**: No.

### IR-08: Any user of the trusted upstream provider gets a local account that can create PATs

* **Severity**: Informational / Low.
* **Category**: Federation, provisioning.
* **Location**: `FederatedIdentityService.java:41-52`.
* **Description**: A first federated sign-in creates a VIEWER automatically (least privilege, by design). A VIEWER holds `pat:manage` and can create read-only PATs. If the upstream realm allows self-registration, anyone can obtain a local identity.
* **Remediation**: Require explicit approval or an allow-list claim for first sign-in, or restrict VIEWER PAT creation by policy; consider `email_verified` for display only.
* **Blocks acceptance**: No.

### IR-09: One signing key for external and internal profiles; no rotation

* **Severity**: Informational (POC), Medium (production).
* **Category**: Cryptographic key management, token confusion defence in depth.
* **Location**: `SigningKeyStore.java`, `AuthorizationServerConfig.java:77-79`.
* **Description**: External tokens, internal tokens and (through the same JWK source) the delegation resolver use one RSA key and one issuer. Confusion between profiles is prevented by claims (`token_use`, `aud`, `typ`, caller), which all services check. A single failed check anywhere makes the profiles interchangeable. There is no rotation or overlapping `kid`s; the key lives in a local volume.
* **Remediation**: Separate keys or issuers for internal tokens so a missing claim check cannot cross profiles; managed key storage with rotation.
* **Blocks acceptance**: No.

### IR-10: Containers are not hardened; base images float; secrets travel in environment variables

* **Severity**: Informational.
* **Category**: Platform hardening.
* **Location**: `docker-compose.yml` (no `cap_drop`, `read_only` or `no-new-privileges`; secrets in `environment:`), Dockerfiles (`eclipse-temurin:21-jre`), demo scripts (`curlimages/curl:latest`).
* **Remediation**: Drop capabilities, read-only root file systems, `no-new-privileges`, pin images by digest, deliver secrets as files or from a manager (backlog 5, 19).
* **Blocks acceptance**: No.

### IR-11: Reports store an unvalidated `projectId`

* **Severity**: Informational.
* **Category**: Input validation, referential integrity.
* **Location**: `ReportController.java:21,43-48`.
* **Description**: `POST /api/reports/generate` stores any `projectId` of up to 20 characters without checking it exists or belongs to the caller. Reports are always created `PRIVATE` and the POC exposes no way for users to publish, so another user's project view does not show them. The field is trusted by nothing.
* **Remediation**: Validate against Service A through delegation, or drop the field from the public API.
* **Blocks acceptance**: No.

### IR-12: One keystore password protects every key store, including the signing key

* **Severity**: Informational.
* **Category**: Secrets handling.
* **Location**: `docker-compose.yml` (`KEYSTORE_PASSWORD` given to the Authorization Server, Gateway, Tomcat, Keycloak and the runners); `SigningKeyStore` takes its password from the same configuration.
* **Remediation**: A distinct secret per key store and per service; secrets manager.
* **Blocks acceptance**: No.

## Test quality assessment

| Question | Finding |
|----------|---------|
| Mock-based tests presented as end-to-end? | No test uses a mock authentication annotation or post-processor (enforced by `TestAuthenticationRulesTest`, proven by planted violations). Module tests (`MockMvc`, Gateway 10 classes, Authorization Server 6) use **real signed tokens** from a test key and, in the services, a **simulated** client-certificate request attribute standing in for Tomcat's handshake. They are labeled component tests in the traceability matrix, and the end-to-end equivalents are the `*IT` classes against real containers. This distinction is easy to miss and is the main place a reader could over-credit a component test. |
| Tests that check only HTTP status? | Of the 30-odd integration classes only `NetworkBoundaryIT` has no body or header assertion, and that is appropriate (it asserts reachability). Several refusals check only the status code of the refusal and not that no side effect happened (for example no token or row was created); the exchange tests do assert absence of a token. |
| Missing negative tests | Session fixation (IR-05a); path variants on `/api/**` (IR-05b); delegation attempted by Service B (the policy refuses it, but the only evidence is `ExchangePolicyIT` for B's client-credentials case, not a delegation attempt); rate limiting (not implemented); PAT count and write amplification (IR-06); replay of an internal token within its lifetime (documented, IR-03); a replaced `JwtDecoder` bean (IR-02). |
| Tests skipped by configuration | 9 spike tests in the Authorization Server and 1 in Service A skip unless certificates and `KEYSTORE_PASSWORD` are present (they passed in Phase 0); mode-specific integration and browser classes skip by design when their mode is off and run in the matching pass of the gate (`assumeTrue` on `UAGP_BFF`, `UAGP_BINDING`, `UAGP_CACHE`: `BffSessionIT`, `BffBrowserIT`, `CertificateBindingIT`, `ExtendedCertificateIT`, `TokenCacheIsolationIT`, `CacheDependencyFailureIT`). The gate counts record the skips. |
| Tests that depend on insecure profiles? | The Gateway swaps its decoder, PAT introspector and exchange client under the `test` profile for **unit and slice tests only**; the integration tests run against the real containers with none of those substitutions. No test or script disables certificate or hostname verification (enforced by `TestAuthenticationRulesTest`). |
| Requirements marked complete without supporting evidence | AC-077 "no account is created" is marked partial (wiring test only). T11's session-fixation claim is cited as verified but has no assertion (IR-05). The requirements checklists and tasks T003 and T027 remain open by the project owner's decision, so **no reviewer sign-off exists on the requirements themselves**. Everything else in the traceability matrix cites a test class that exists (checked by `scripts/check-docs.sh`) and a recorded result. |
| Quality of the scanners | `scan-secrets.sh`, `scan-logs.sh` and `CredentialLeakScanIT` are each proven by planted values before being trusted. |

## Result of the dynamic checks, in one line

IR-02, IR-03, IR-04 and IR-06 were reproduced as described; IR-05's two worries were not (no path bypass, session id changes at sign-in), leaving only a test gap; no finding changed severity, and no new finding of High or Critical severity appeared. The acceptance decision stands: PASS WITH CONDITIONS.

## Prioritized remediation list

1. **IR-04** Step-up (or BFF-only) for PAT creation and for `identity:admin`; notify on PAT creation. Highest value for the least work.
2. **IR-02** Make the starter's validators apply to any `JwtDecoder` bean, or fail startup; add the test.
3. **IR-01** Run each service in its own process with its own key and secret before any claim about service identity under compromise; remove the shared keystore password.
4. **IR-05** Add the session-fixation and the encoded-path tests, or reword T11 and AC-053.
5. **IR-06** Per-user PAT cap, throttled `last_used`, rate limiting and lockout.
6. **IR-09** Separate signing keys (or issuers) for internal and external tokens; managed rotation.
7. **IR-03** Decide the acceptable revocation window; shorten the lifetime, bind tokens by default, add `jti` tracking where needed.
8. **IR-08, IR-10, IR-11, IR-12, IR-07** Provisioning policy, container hardening and image pinning, referential check on `projectId`, per-service secrets, edge `Host` validation.
9. Obtain an actual independent review and a penetration test, and close the requirements checklists, before any production decision.
