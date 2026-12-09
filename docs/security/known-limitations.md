# Known limitations of the POC

These are real and observed or by design. None is hidden by the tests. The first block is verbatim behavior of the delivered code; the second is what was not built.

## Behavior to expect

| # | Limitation | Why it matters | Where recorded |
|---|-----------|----------------|----------------|
| L1 | Issued internal tokens cannot be revoked inside their 150 s window (120 s + 30 s skew) | A stolen internal token works until it expires | `revocation-behavior.md` |
| L2 | One JVM hosts both services; a compromised WAR can read its neighbour's memory | Certificate and audience separation is logical only | S-02, threat T14 |
| L3 | Authorization table readable in H2 holds live tokens (external up to 300 s, refresh up to 30 min for the BFF client) | File access to the database file is token access. PATs are not stored raw | S-03 |
| L4 | No rate limiting, lockout or abuse detection | Online guessing is not throttled | S-05, backlog 2 |
| L5 | In-memory BFF sessions and cache, single instance; restart signs everyone out | No availability or scale-out | S-06 |
| L6 | Development CA, signing key, client secrets and the PAT hash key live on local volumes and in `.env` | Anyone with the volume or file holds them | S-04 |
| L7 | A `report:admin` PAT can be created only through `gateway-bff` (no SPA client carries both scopes) | Documented in the client matrix | `matrices.md` |
| L8 | `spa` mode: a script injected into the page can use the in-memory token for up to 300 s | BFF mode removes token theft but not XSS | `browser-authentication-modes.md` |
| L9 | The test runner holds development workload keys | The runner image is highly privileged and must never be reused | S-07 |
| L10 | Management endpoints share the Gateway port behind a credential; the other services expose none | Operations credential is a shared secret | S-09 (updated) |
| L11 | The service-to-service delegation depth is one hop | No chains | spec FR-037 |
| L12 | Floating tags: `eclipse-temurin:21-jre` (runtime images), `curlimages/curl:latest` (demo scripts) | Rebuilds may change base layers | `production-hardening-backlog.md` |
| L13 | Measured latency is one local run on one machine | No performance claim | `performance-notes.md` |
| L14 | AC-077 "no account is created" for an unmapped federated identity is proven only by a wiring test, because the runners cannot read the Authorization Server database | Partial evidence | `test-evidence.md` |
| L15 | Combined modes (binding + BFF + cache together) were not run as their own pass; each mode was run alone and on the defaults | Interactions untested | `milestone-e-report.md` |
| L16 | 9 spike tests are skipped unless certificates and `KEYSTORE_PASSWORD` are present (they ran in Phase 0) | Not part of the default gate | `test-evidence.md` |
| L17 | No independent security review or penetration test; no reviewer sign-off on the requirement checklists | Not a certification | `final-poc-report.md` |

## Not built (production concerns)

See `docs/production-hardening-backlog.md`: managed keys and rotation, secrets manager, certificate automation and revocation checking, `private_key_jwt` for confidential clients, sender-constrained external tokens, durable audit, MFA and identity lifecycle, dynamic RBAC, distributed state, high availability, back-channel logout, accessibility and localization, container and dependency scanning in CI.
