# Negative security demonstrations

```bash
scripts/demo.sh negative
```

Real output from 2026-12-09:

```
Credentials that must not work (401, or 400 for a malformed request; never a redirect to a login page)
  no credential                                                            -> 401
  garbage bearer value                                                     -> 401
  access token with its last characters altered (signature)                -> 401
  an ID token used as an API credential                                    -> 401
  a PAT with a wrong secret part                                           -> 401
  two Authorization headers                                                -> 400

Authenticated but not permitted (403)
  viewer tries to create a project                                         -> 403
  PAT limited to project:read tries to create one                          -> 403
  PAT tries to create another PAT                                          -> 403
  ordinary user calls an administrator operation                           -> 403
  a path that is not in the route table                                    -> 403

Spoofed identity headers change nothing: the principal is the one in the token
  X-User-Id: <carol's id>, X-Principal: carol, X-Scope: project:admin      -> principalId stays usr_…0001 (alice)

Revocation takes effect on the very next request
  PAT before revoking                                                      -> 200
  the same PAT after revoking it                                           -> 401
  access token after its client revoked it                                 -> 401

Unsafe redirect and PKCE mistakes at the Authorization Server (no code is issued)
  redirect_uri not registered for the client                               -> 400
  public client without PKCE                                               -> 302 …/callback error=invalid_request
```

More negative cases are executable tests: wrong issuer, expired, unapproved algorithm (`InternalTokenValidationTest`); upstream and ID tokens at services (`UpstreamTokenRejectionIT`); cross-service use (`ServiceCrossAudienceIT`); direct service access without a certificate (`MutualTlsIT`, `NetworkBoundaryIT`); BFF CSRF (`BffSessionIT`). Mapped per criterion in `../architecture/traceability.md`.
