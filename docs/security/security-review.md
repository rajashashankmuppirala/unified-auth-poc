# Security review (Phase 9, 2026-12-09)

A self-review by the implementer, by source, configuration, scripts, build artifacts and logs, using the checklist from the Milestone F request. It is **not** an independent review, a penetration test or a certification; no reviewer sign-off exists (the requirements checklists stay open by the project owner's decision).

| # | Check | Method | Result |
|---|-------|--------|--------|
| 1 | Hard-coded secrets | `scripts/scan-secrets.sh` (466+ files: credential shapes, JWTs, PATs, PEM, known-secret values); `.env` is generated and git-ignored; `.env.example` holds placeholders | Clean. Two token-shaped test literals were found and removed by assembling them at runtime (`RedactingMessageConverterTest`, `demo-negative.sh`) |
| 2 | Committed private keys or keystores | same scan; `infrastructure/certificates/out` is generated and ignored | Clean |
| 3 | Raw PAT storage | Code review of `PatService`, `PatHasher`, schema; `PatManagementIT`; database holds only the keyed hash | Clean |
| 4 | Credential logging | Redacting log converter, event logger redaction, query-free access logs; `RedactingMessageConverterTest`; `scripts/scan-logs.sh` over every container log after every pass of the gate (self-tested with planted values); `CredentialLeakScanIT` over 25+ real responses | Clean |
| 5 | JWT signing secrets outside the Authorization Server | Only `SigningKeyStore` holds a private signing key; Gateway and services receive public keys through JWKS; starter has no signing dependency (`StarterDependencyRulesTest`) | Clean |
| 6 | Disabled issuer, audience, TLS or hostname validation | No property turns a validator off (`PlatformSecurityPropertiesTest`, `StarterDependencyRulesTest`); no trust-all or hostname-verifier override anywhere (`TestAuthenticationRulesTest` over every test source and script) | Clean. See note A |
| 7 | Broad `permitAll` | Four sites, all justified below | Acceptable. See note B |
| 8 | CSRF disabled where sessions are used | Four `csrf.disable()` sites, all on stateless bearer chains that read no cookie and create no session; the BFF session chain and the Authorization Server's login keep CSRF on (`BffChainTest`, `BffSessionIT`) | Acceptable. See note C |
| 9 | Unauthorized grants | `ClientRegistrationMatrixTest` compares configuration with the documented matrix; `ExchangePolicyIT` | Clean |
| 10 | Unsafe redirects | Exact redirect URIs only; unregistered redirect gets 400 with no code; post-logout redirect URIs are registered per client (exact match) and the BFF central-logout link is a one-time ticket | Clean (`PkceFlowIT`, `LogoutIT`, `scripts/demo.sh negative`) |
| 11 | User-controlled destinations | Route table fixes destination host, path prefix and audience; `resource` parameter rejected; `X-` headers ignored | Clean (`HeaderSanitizationIT`, `GatewayErrorsIT`) |
| 12 | Unrestricted actuator | Health without details is open; metrics need the operations credential; every other endpoint disabled; management ports unpublished | Clean (`ManagementEndpointsIT`, `NetworkBoundaryIT`) |
| 13 | Test-only configuration outside its profile | Test certificates, the `rogue`/`intruder`/`expired` identities and the `{noop}` password marker exist only under `src/test` and in the test runner images; `scripts/check-compose.sh` checks the runners' network attachment (public: edge only, private: backend only, cross: both), and the runners are in the `tests` Compose profile, so a plain `docker compose up` does not start them | Clean |
| 14 | Dependency and image versions | `scripts/check-versions.sh` rejects milestone/RC/snapshot versions; floating tags are used by the runtime base image and by the demo scripts | Open: backlog item (see below) |

## Notes

**A. `validateType(false)`** at the Gateway and starter decoders switches off the library's header-type check only so that the project can apply its own stricter, explicit `typ=at+jwt` validator in the validator chain (`InternalTokenValidationTest`: header-type case). It is not a relaxation.

**B. `permitAll` sites.** (1) Gateway static-content chain: `GET /**` public static assets only; every other method is denied and anything not an API route answers 404. (2) Gateway management chain: `/actuator/health` without details. (3) BFF chain: `GET /bff/session` and `/bff/logout/central` (the session probe answers JSON for anonymous callers, and the central logout link carries its own one-time ticket). (4) Authorization Server: `/login`, `/error`, `/logout/complete`, `/actuator/health/**`.

**C. `csrf.disable()` sites.** Gateway bearer chain and static chain, Authorization Server identity API chain, starter service chain. Each chain is bearer-only (cookies are never read, no session is created), so there is no ambient credential for a forged request to ride. Where a cookie session exists (the BFF chain, the Authorization Server login) CSRF protection is on.

## Findings fixed during the review

None required source changes beyond the two test-literal removals above. Earlier milestones' defects found by testing are listed in `docs/test-evidence.md`.

## Deferred production concerns

Listed separately in [`known-limitations.md`](known-limitations.md) and `docs/production-hardening-backlog.md`; headline items: floating image tags (`eclipse-temurin:21-jre`; `curlimages/curl:latest` used by `demo-mtls.sh`, `demo-binding.sh` and a spike script), no rate limiting, one JVM for both services, development CA and secrets on local volumes, in-memory sessions and cache, tokens readable in the H2 authorization table.
