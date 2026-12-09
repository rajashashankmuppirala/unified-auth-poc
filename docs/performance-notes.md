# Performance notes and token-cache policy

This page states what the token cache does, when it may and may not be used, how long a revoked credential can still be honoured, and what was measured. It asserts no performance
target. Numbers appear only in "Latest measurement", written by `scripts/measure-latency.sh` (also `./scripts/demo.sh latency`).

## What is cached

Only the **internal access token** the Gateway obtains from the Authorization Server by token exchange. Nothing else: not an introspection answer, not a validated principal, not an
external token, and never a delegated token (Service A's exchange for Service B is not cached anywhere). Off by default (`UAGP_CACHE=true` / `uagp.token-cache.enabled`).

## When a cached token may be served (the rule, with no exceptions)

On **every** request, hit or miss, in this order:

1. **The source credential is confirmed active at the Authorization Server**, and the answer includes what it holds NOW (current effective scopes and roles). A PAT was just
   introspected while the request was authenticated; an access token is introspected at that moment. These answers are **never cached**.
2. The key is built: keyed fingerprint of the credential (HMAC-SHA-256, random per-process key, never the raw credential), subject, target audience, canonical scope set, a hash of
   the permissions from step 1, tenant (none today), acting client, and the certificate context the token will be bound to.
3. Hit: the stored internal token is used and **no exchange** happens. Miss: one exchange (concurrent requests for the same key share it), the result is stored.

So a hit saves the exchange and nothing else. It does not save the revalidation, which is why the saving is modest (see the measurement).

## Entry lifetime

An entry expires **10 seconds before** the internal token does (default 120 s lifetime, so about 110 s), is never extended by reads, is never kept past the token, and is not stored at
all if the token has 10 seconds or less left. The cache holds at most 1000 entries (configurable, bounded). A failed exchange stores nothing.

## Revocation windows (FR-048)

| Event | Window with the cache OFF | Window with the cache ON |
|-------|---------------------------|--------------------------|
| PAT revoked, account disabled, access token revoked | None: refused on the next request | **None**: the next request's revalidation says inactive; the cached entry is not consulted |
| A permission is removed from a role | None: the exchange re-applies current permissions | **None**: the permissions hash changes, so the key changes and a fresh exchange is refused |
| An internal token already handed to a service | Until its expiry (at most 120 s) | Same: tokens already issued are not recalled |
| Delegation (Service A to B) | Source is re-checked at each exchange | Unchanged: not cached |

## When the Authorization Server cannot be reached (decided policy: fail closed)

If the revalidation cannot be performed (server stopped, slow beyond the 2 s connect / 5 s read bounds, or answering unintelligibly) the request is answered **503** and the cache is
**not consulted**, even if a perfectly valid, unexpired token for that very request is stored. The Gateway never forwards the external credential as a fallback either. This was chosen
because serving from the cache would let a revoked credential keep working through exactly the outage in which nobody can say whether it was revoked. A previously validated, still-valid
cached token is therefore **not** used under any outage. Verified by `CacheDependencyFailureIT` (stopped and paused server, warm cache, hit counter unchanged).

## Reading the measurement honestly

* One machine, loopback, sequential requests, one credential, one route; Docker on a laptop. Numbers vary run to run; a single run is not a benchmark.
* "Cache on" still pays one introspection per request (an Authorization Server round trip), so the saving is the exchange only.
* Warm-up requests are excluded; in the "on" row every measured request is therefore a hit. The first request after a cold start costs a miss and is not in the sample.
* The exchange counter is the Gateway's own metric (`uagp.gateway.exchange`), hits and misses are `uagp.gateway.token.cache`.

### Latest measurement (2026-12-09T19:33Z)

Host: Darwin arm64, Docker 29.5.2; everything on one machine over loopback; 200 requests per setting after 20 warm-up requests; sequential; one access token; route `GET /api/projects`.

```
off  n=200  median=   15.9 ms  p95=   21.9 ms  mean=   16.5 ms  max=   25.5 ms  exchanges=200  cache_hits=0    cache_misses=0
on   n=200  median=   14.1 ms  p95=   18.3 ms  mean=   14.6 ms  max=   36.5 ms  exchanges=0    cache_hits=200  cache_misses=0
```
