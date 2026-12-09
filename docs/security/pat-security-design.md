# PAT security design

A personal access token (PAT) is a long-lived bearer credential for scripts. It is the most dangerous credential in the system, so it is the most constrained.

| Property | Design | Evidence |
|----------|--------|----------|
| Format | `pat_<16 hex id>_<43 base64url secret>`; the id part is public and used for lookup | `PatAuthenticationIT` |
| Entropy | 32 random bytes from `SecureRandom` for the secret part | code (`PatCodec`) |
| Storage | Only `HMAC-SHA256` of the token (with a stored hash version) keyed with `PAT_HASH_KEY` is stored; the value is shown once at creation and never again, never logged, never returned by list | `PatManagementIT`, `CredentialLeakScanIT`, `scripts/scan-logs.sh` |
| Comparison | Constant-time comparison (`MessageDigest.isEqual`) | code (`PatService`, `PatHasher`) |
| Expiry | Default 30 days, maximum 90 (the configuration refuses larger values); an expired PAT fails at once | `PatAuthenticationIT` |
| Scopes | A subset of both the creating token and the owner's **current** permissions, from the grantable list only. Never `pat:manage`, `identity:admin`, `report:system`, `openid` or `profile` | `PatManagementIT` (`creationIsRefusedForScopesBeyondTheTokenOrTheUser`) |
| Role change | Effective scopes are recomputed on every request: a role change removes a PAT's scope on the next request | `PatManagementIT` (`aRoleChangeRemovesAPatsScopeOnTheNextRequest`), `CacheRevocationIT` with the cache on |
| Who can create | Only an interactive user token with `pat:manage`. A PAT cannot create, list or revoke PATs; a machine token cannot | `PatManagementIT` |
| Who validates | Only the Gateway client may call the PAT introspection endpoint, over mutual TLS on the private listener; the Authorization Server validates the PAT **again** at exchange | `PrivateListenerIT`, `PatOAuthParityIT` |
| Caching | A PAT result is never cached; every request is introspected, even with the token cache on | `CacheRevocationIT`, `TokenCacheIsolationIT` |
| Revocation | Immediate for every later request. Revoking twice is safe | `PatAuthenticationIT`, `scripts/demo.sh negative` |
| Owner disabled | PAT fails at once; re-enabling the owner restores it | `PatAuthenticationIT` |
| Invalid PAT | 401 with a uniform body, never a redirect, never a fallback to another mechanism | `PatAuthenticationIT`, `GatewayErrorsIT` |
| Downstream | A service never sees a PAT: it sees an internal token with `source_type=pat`, `origin_client_id=pat` | `ServiceCrossAudienceIT`, `UpstreamTokenRejectionIT` |
| Logs | A redacting converter masks PAT-shaped values; a post-run scan of every container log finds none | `RedactingMessageConverterTest`, `scripts/scan-logs.sh` |

## Not done in the POC

No per-PAT rate limit or lockout, no IP restriction, no secret scanning registration with a provider, only one hash key version exists (the record carries a version for later rotation, but no second key is configured), and no hardware-backed storage of `PAT_HASH_KEY`. See [`known-limitations.md`](known-limitations.md).
