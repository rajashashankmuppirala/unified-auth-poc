# Revocation behavior

What stops working, how fast, and why. Spec: FR-017, FR-047, FR-048, FR-056, FR-062.

| Event | Effect on **new** requests at the Gateway | Effect on **already issued** internal tokens | Evidence |
|-------|-------------------------------------------|---------------------------------------------|----------|
| PAT revoked | Refused at the next request (PATs are introspected every time, never cached) | Live until expiry, at most 120 s plus 30 s skew (150 s). Delegation from them is refused at once because the source is re-validated | `PatAuthenticationIT`, `DelegationIT`, `scripts/demo.sh negative` |
| PAT expired | Refused | same | `PatAuthenticationIT` |
| Owner disabled | PAT and OAuth requests refused at the next request; exchange refused | same | `PatAuthenticationIT`, `BusinessAuthorizationIT` |
| Role changed | Effective scopes recomputed per request: a role change removes a scope on the next request (PAT and OAuth) | same | `PatManagementIT`, `CacheRevocationIT` |
| OAuth access token revoked (RFC 7009) | Refused at the next request: the Gateway introspects the source before exchange | same | `RevokedTokenIT`, `scripts/demo.sh negative` |
| SPA "sign out of this app" | The app's token is revoked (above) | same | `LogoutIT` |
| SPA "sign out everywhere" | Central session ends; **no token is revoked**: tokens already held expire within 300 s | same | `LogoutIT` |
| BFF logout | Server-side tokens revoked, session destroyed, old cookie useless | same | `BffSessionIT`, `BffBrowserIT` |
| Authorization Server unreachable | Fail closed: 503 for credentials that need it; no stale reuse | Not asserted: key-fetch behavior of a service during an outage is not separately tested | `AuthorizationServerOutageIT`, `CacheDependencyFailureIT`, `scripts/test-outage.sh` |

## With the token cache on (`UAGP_CACHE=true`)

The cache stores **internal tokens only**, keyed by credential fingerprint, subject, audience, scopes, permission hash, tenant, actor and certificate context, and expires 10 s before the token does.
Before any cached token is used, the **source credential is checked again** (introspection is never cached). Consequence: revocation, disabling and role changes are as fast with the cache on as off;
the cache saves only the exchange. If the source cannot be confirmed, the request fails closed (503) and the cached token is not served. Evidence: `CacheRevocationIT`, `CacheDependencyFailureIT`, `scripts/test-cache-failures.sh`.

## The documented window

An internal token already issued to a service is a bearer token with no revocation list in the services. Window: 120 s lifetime + 30 s skew = **150 s** by default. Shorten `internal-token-ttl` to narrow it; the cost is more exchanges.
