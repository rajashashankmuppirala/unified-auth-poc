# Security test results

Source of truth: [`../test-evidence.md`](../test-evidence.md) (every run, every defect). Mapping from each acceptance criterion to its test: [`../architecture/traceability.md`](../architecture/traceability.md). This page summarizes the security-relevant results; it records only what was executed.

## Full gate: `scripts/test.sh --phase 8` (2026-12-09, exit 0, four configurations)

Defaults; certificate binding on; BFF on; token cache on. Per configuration: integration public 74, private 25, cross 45, browser 47 (some mode-specific cases skipped by design), plus boundary, correlation, service-error, outage and credential-leak scripts. Maven: starter 43, Authorization Server 188 (9 env-gated spikes skipped), Gateway 58, Service A 30 (1 skipped spike), Service B 13. UI: 27.

## Phase 9 additions (2026-12-09)

| Check | Result |
|-------|--------|
| `CredentialLeakScanIT` (scanner proven by planted values of every kind; 25+ real responses, assets and public pages scanned) | 2 of 2 pass |
| `scripts/scan-logs.sh` (self-test with 7 credential kinds and a secret value; then every container log) | self-test pass; logs clean |
| `TestAuthenticationRulesTest` (no mock authentication, no trust-all, no blanket certificate bypass, no `@Disabled` in any test source or script; proven by planted violations) | 3 of 3 pass |
| `scripts/scan-secrets.sh` | clean |
| `LocalSignInIT` with the mismatched-`nonce` test | 6 of 6 pass |
| `scripts/test.sh --suite security` (selected classes on the running stack) | see `verification-report.md` |
| `scripts/verify-examples.sh` (13 documented curl calls, statuses compared in order) | 13 of 13 match |
| `scripts/demo.sh negative`, `scripts/demo.sh bff` | run; output recorded in `../demo/negative-security.md` and `../demo/bff.md` |

## What the security tests cover

Authentication (PKCE, federation, SSO, client credentials, PAT, disabled user, BFF, logout); exchange policy and escalation; downstream validation (expired, tampered, wrong issuer/audience/type, unapproved algorithm, external/ID/upstream/PAT tokens, cross-service, spoofed headers); network and workload (unpublished ports, route restriction, mTLS cases); delegation and machine calls; browser (PKCE S256, invalid verifier, state, nonce, redirect restriction, cookie attributes, CSRF, bearer-only API rejects sessions, no tokens in storage in BFF mode); cache and failure (isolation, expiry-aware eviction, revocation, outage fails closed). The per-criterion list is the traceability matrix.

## What was not tested

Independent penetration testing, fuzzing beyond the unit-level malformed cases, load or soak testing, combined modes, a second host, and real browsers other than Chromium.
