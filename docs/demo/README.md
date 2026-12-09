# Demonstrations

Run `scripts/start.sh` first. Command-line demos need `curl`, `jq` and `python3` on the host; they do not need `/etc/hosts` entries. Output shown in these pages is real, from a run on 2026-12-09, with secrets and token bodies shortened.

| Guide | Command | Shows |
|-------|---------|-------|
| [`browser-demonstration.md`](browser-demonstration.md) | browser | PKCE sign-in, federated sign-in, SSO across two apps, PAT screen, logout levels |
| [`curl-demonstration.md`](curl-demonstration.md) | `scripts/demo.sh core`, `scripts/verify-examples.sh` | Discovery, machine access, PAT, mTLS, negatives in order; the documented curl examples |
| [`client-credentials.md`](client-credentials.md) | `scripts/demo.sh machine` | Machine token and what a machine may and may not do |
| [`pat-usage.md`](pat-usage.md) | `scripts/demo.sh pat` | Create, list, use a PAT |
| [`pat-revocation.md`](pat-revocation.md) | `scripts/demo.sh negative` | Revocation and expiry take effect on the next request |
| [`token-exchange.md`](token-exchange.md) | development credentials | RFC 8693 exchange examples, with the refusals |
| [`negative-security.md`](negative-security.md) | `scripts/demo.sh negative` | A catalogue of things that must be refused |
| [`bff.md`](bff.md) | `UAGP_BFF=true scripts/start.sh && scripts/demo.sh bff` | Server-side sessions, CSRF, logout |
| [`mtls.md`](mtls.md) | `scripts/demo.sh mtls`, `binding` | Mutual TLS cases and certificate-bound tokens |
| [`cache-comparison.md`](cache-comparison.md) | `UAGP_CACHE=true scripts/start.sh && scripts/demo.sh cache` | Cache off versus on, and why revocation is unaffected |

Development credentials come from `.env` (generated; never committed). In commands below, `set -a; . ./.env; set +a` loads them into your shell.
