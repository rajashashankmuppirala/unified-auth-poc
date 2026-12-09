# Demonstration walkthrough and troubleshooting

A reviewer path from a clean machine to a complete demonstration. Each step names the command and what to look for. Deeper guides: [`demo/README.md`](demo/README.md).

## Path (about 25 minutes plus first-time downloads)

| # | Step | Command | Look for |
|---|------|---------|----------|
| 1 | Hosts (once, browser only) | `echo '127.0.0.1 auth.uagp.test app-a.uagp.test app-b.uagp.test bff.uagp.test idp.uagp.test' \| sudo tee -a /etc/hosts` | Needed only for the browser |
| 2 | Build | `scripts/build.sh` | `BUILD SUCCESS`, then images built |
| 3 | Start | `scripts/start.sh` | Ends with "Running" and the URL list; every container healthy |
| 4 | Command-line demo | `scripts/demo.sh core` | Each step prints its results; ends with "done" |
| 5 | Browser demo | [`demo/browser-demonstration.md`](demo/browser-demonstration.md) | PKCE sign-in, SSO to App B, PAT created, logout levels |
| 6 | Examples | `scripts/verify-examples.sh` | `EXAMPLES VERIFIED` |
| 7 | Security suite | `scripts/test.sh --suite security` | Scanners pass, selected integration classes pass |
| 8 | Optional modes | `UAGP_BFF=true scripts/start.sh && scripts/demo.sh bff`; `UAGP_BINDING=true scripts/start.sh && scripts/demo.sh binding`; `UAGP_CACHE=true scripts/start.sh && scripts/demo.sh cache` | Each demo's output (see `demo/`) |
| 9 | Stop or reset | `scripts/stop.sh` or `scripts/reset.sh` | Data kept, or everything removed |

The default start uses five commands in total (hosts line, build, start, demo, stop), within the limit of SC-002.

## Troubleshooting

| Symptom | Cause | Fix | Reproduced |
|---------|-------|-----|-----------|
| `curl: (6) Could not resolve host: app-a.uagp.test` | The names are not in `/etc/hosts` | Add the hosts line from step 1, or use `--connect-to app-a.uagp.test:8443:127.0.0.1:8443` | Yes |
| `curl: (60) SSL certificate ... self-signed certificate in certificate chain` | The development CA is not trusted by curl | Add `--cacert infrastructure/certificates/out/public/server-ca.pem` (never `-k`) | Yes |
| `bind: address already in use` on port 9000 (or 8443, 8444) | Another process uses it | `AS_HOST_PORT=19000 scripts/start.sh` for 9000; stop the other process for 8443 and 8444. `scripts/check-boundary.sh` lists the published ports | Yes: port 9000 was held by another project on the verification machine, so `AS_HOST_PORT=19000` was used for every command-line and test run. Browser sign-in at 19000 would not match the issuer URL, so free port 9000 for browser use |
| `.env missing` | Setup has not run | `scripts/setup.sh` (or `scripts/start.sh`, which calls it) | Yes: `docker compose` stops with "required variable KEYSTORE_PASSWORD is missing a value: run scripts/setup.sh" when `.env` is absent |
| Sign-in loops or "invalid redirect" | The browser uses a host not registered for the client (for example `localhost`) | Use the `.uagp.test` names exactly | Yes: an unregistered `redirect_uri` (`localhost`) gets 400 from the Authorization Server |
| `401` on `/api/...` right after a script used to work | Token expired (300 s) or the PAT was revoked/expired | Get a new token (`scripts/demo.sh token alice`); list PATs | Yes (`scripts/demo.sh negative`) |
| `503` from the Gateway | The Authorization Server is not reachable; the Gateway fails closed | Start or repair it: `docker compose up -d authorization-server` | Yes: with the Authorization Server stopped a request returns 503; it recovers after `docker compose up -d --wait authorization-server` |
| `bff.uagp.test` returns 404 or no session API | BFF mode is not enabled | `UAGP_BFF=true scripts/start.sh` | Yes: 404 on the BFF host in default mode; `scripts/demo.sh bff` prints the hint |
| Tests cannot reach a service from the host | By design: Tomcat and the private listener are not published | Tests run in containers (`scripts/test.sh`) | Yes: `scripts/check-boundary.sh` and `NetworkBoundaryIT` show nothing answers on the private ports |

Rows reproduced on 2026-12-09 on the clean copy. Three common-sense items were deliberately left out because they could not be reproduced here: the browser's certificate warning (import `server-ca.pem` or accept it for the three sites), a container that stays unhealthy (`docker compose logs <service>`, then `scripts/reset.sh` and `scripts/start.sh`), and Docker running out of memory or disk (raise the limits to about 8 GB).
