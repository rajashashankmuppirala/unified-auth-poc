# Recommended production rollout sequence and rollback

## Sequence

1. Stand up the Authorization Server and obtain trust (issuer URL, JWKS, client registrations) in a staging environment that mirrors production networking. Run the discovery and issuer-consistency checks from every network (`scripts/demo.sh discovery`).
2. Issue workload certificates; verify the mutual-TLS refusal cases (no cert, wrong CA, wrong identity, expired, wrong hostname) on staging.
3. Deploy the Gateway in observation mode (stage 1 of `gradual-migration.md`).
4. Migrate **one** low-risk service to internal tokens (stage 2), with the original path still available. Run the security suite against it.
5. Move browser applications to PKCE (or BFF), one application at a time; enable SSO between them.
6. Introduce PATs and client-credentials clients for scripts; retire shared keys.
7. Migrate remaining services; then stage 3 (internal tokens only) service by service.
8. Take the Authorization Server's private listener and Tomcat off any public path; confirm with a port scan from outside.
9. Turn on certificate binding, then the cache, one at a time, with their own test passes. The POC never ran the combined modes as one pass; run it before relying on it.
10. Schedule the hardening backlog (managed keys, rate limiting, audit trail, rotation).

## Rollback

| Step | How to roll back | Watch out for |
|------|------------------|---------------|
| Gateway observation | Route traffic around it | None; it was pass-through |
| Service on internal tokens (stage 2) | Stop issuing exchange tokens for that audience; the service still accepts original tokens | Tokens already issued live up to 150 s |
| Browser apps on PKCE/BFF | Re-point the app to the old sign-in; keep the old client registration until the cut is stable | Sessions are lost on rollback |
| PATs | Disable creation; revoke by owner or administrator; scripts return to the old key | PATs created in the meantime stop working: tell their owners |
| Certificate binding / cache | Switch the flag off; no data migration | Requests fail closed while the Authorization Server is unreachable regardless of mode |
| Stage 3 (original path removed) | Redeploy the previous WAR | Keep the previous WAR and its configuration for one release |

Never roll back by disabling a validator, accepting tokens from another issuer, or opening the private listener: roll back by routing, not by weakening checks.
