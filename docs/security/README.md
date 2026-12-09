# Security documentation

| Document | Content |
|----------|---------|
| [`threat-model.md`](threat-model.md) | Assets, boundaries, threats T1 to T24, controls, tests, residual risk |
| [`token-profiles.md`](token-profiles.md) | The four token profiles and what each side validates |
| [`claim-definitions.md`](claim-definitions.md) | Claims, with observed values; authoritative table in `../architecture/token-claims.md` |
| [`client-registration-matrix.md`](client-registration-matrix.md) | Clients, grants, redirects, scopes |
| [`audience-matrix.md`](audience-matrix.md) | Audiences and who accepts them |
| [`scope-matrix.md`](scope-matrix.md) | Scopes by role, machine and PAT |
| [`exchange-policy.md`](exchange-policy.md) | Who may exchange what for what |
| [`pat-security-design.md`](pat-security-design.md) | PAT format, storage, limits |
| [`certificate-trust-model.md`](certificate-trust-model.md) | CAs, names, mutual TLS, binding |
| [`revocation-behavior.md`](revocation-behavior.md) | What stops working and how quickly |
| [`security-review.md`](security-review.md) | The Phase 9 self-review |
| [`security-test-results.md`](security-test-results.md) | What was run and what passed |
| [`known-limitations.md`](known-limitations.md) | What this POC does not do |

Nothing here is a security certification.
