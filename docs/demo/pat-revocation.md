# PAT revocation (and expiry, disabled owner)

```bash
scripts/demo.sh negative        # the "Revocation takes effect on the very next request" section
```

Real output:

```
PAT before revoking                                          -> 200
the same PAT after revoking it                               -> 401
access token after its client revoked it                     -> 401
```

The Gateway introspects every PAT on every request and the result is never cached (not even with `UAGP_CACHE=true`), so revocation is visible on the next request. An internal token already issued
lives until it expires (at most 150 s); see [`../security/revocation-behavior.md`](../security/revocation-behavior.md). Expiry, a disabled owner, and a role change behave the same way: `PatAuthenticationIT`, `PatManagementIT`, `CacheRevocationIT`.
