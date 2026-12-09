# Cache comparison demonstration

```bash
UAGP_CACHE=true scripts/start.sh
scripts/demo.sh cache              # = scripts/demo.sh latency; writes docs/performance-notes.md and leaves the cache OFF
```

Real output from one run on one laptop (Docker Desktop, Apple silicon), 200 requests per setting after 20 warm-up requests, one token, `GET /api/projects`, one request at a time:

```
off  n=200  median=15.9 ms  p95=21.9 ms  mean=16.5 ms  max=25.5 ms  exchanges=200  cache_hits=0
on   n=200  median=14.1 ms  p95=18.3 ms  mean=14.6 ms  max=36.5 ms  exchanges=0    cache_hits=200
```

Reading it: the cache removes the exchange (200 to 0) and saves about 2 ms median here. It does **not** remove the source revalidation (introspection is never cached), so the saving is modest by design, and revocation is as fast as without the cache. This is one local run, not a benchmark; no performance target is claimed.

Policy, windows and failure behavior: [`../performance-notes.md`](../performance-notes.md). Tests: `TokenCacheTest`, `TokenCacheIsolationIT`, `CacheRevocationIT`, `CacheDependencyFailureIT`, `scripts/test-cache-failures.sh`.
