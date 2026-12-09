# Command-line demonstration

```bash
scripts/start.sh
scripts/demo.sh core            # discovery, machine, pat, mtls, negative, in order
scripts/verify-examples.sh      # the documented curl examples, run exactly as written
```

Each step can also be run alone (`scripts/demo.sh discovery|machine|pat|mtls|negative|token alice`). The `core` demo stops at the first failing step.

## Discovery (real output)

```
issuer:         https://auth.uagp.test:9000
pkce methods:   ['S256']
jwks keys:      [('rXSD8JxeIY70...', 'RS256')] private material present: False
OK: the same canonical issuer is seen from all three places.      (host, public runner, private runner)
```

## The documented curl examples

`specs/001-unified-auth-gateway/contracts/curl-examples.md` is executable documentation: `scripts/verify-examples.sh` extracts its bash blocks, runs them exactly as written with certificate and hostname verification on, and compares the HTTP status of each of the 13 calls with the `# expect:` comment that follows it. Result: **13 of 13 match** (200, 200, 201, 200, 200, 204, 401, 401, 401, 403, 403, 200, 200).

## Quick manual session

```bash
set -a; . ./.env; set +a
CA=infrastructure/certificates/out/public/server-ca.pem
TOKEN=$(scripts/demo.sh token alice)                      # a real PKCE sign-in, driven by curl
curl -sS --cacert $CA -H "Authorization: Bearer $TOKEN" https://app-a.uagp.test:8443/api/projects
```

If the host names are not in `/etc/hosts`, add `--connect-to app-a.uagp.test:8443:127.0.0.1:8443` (and `auth.uagp.test:9000:127.0.0.1:$AS_HOST_PORT`).
