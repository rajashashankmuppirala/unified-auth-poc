# Browser demonstration

Prerequisite: the `/etc/hosts` line from the README, `scripts/start.sh`, and a browser willing to accept (or trust) the development CA certificate `infrastructure/certificates/out/public/server-ca.pem`.
Passwords: `grep USER_ .env`.

| # | Do | Expect | What it proves |
|---|----|--------|----------------|
| 1 | Open https://app-a.uagp.test:8443 | Banner "Direct SPA mode"; a sign-in button | App is a public client, no secret in the page |
| 2 | Sign in as `alice` (local) | You land on the status page showing user, scopes, roles | Authorization Code with PKCE (S256), state and nonce checked; token kept in memory only |
| 3 | Open https://app-b.uagp.test:8443 | Signed in with **no password prompt** | SSO through the Authorization Server's central session |
| 4 | In App A open "Projects": create one, then "Generate report" | Project appears; report appears in App B's list | Gateway to Service A, delegation from A to B as alice |
| 5 | Open "Personal access tokens": create one with `project:read` | A value `pat_…` is shown **once** | PAT shown once, scopes limited to the signed-in user's |
| 6 | Revoke it | Status turns Revoked | See `pat-revocation.md` for the curl proof |
| 7 | Sign out of App A ("this app") | App A is signed out; App B still works until its own token expires | Per-app logout revokes only that app's token |
| 8 | "Sign out everywhere" | Central session ends; next authorization request asks for credentials | Central logout (tokens already issued expire within 300 s) |
| 9 | Sign in as `dana` | Generic "invalid credentials" message | Disabled user refused with the same message as a wrong password |
| 10 | Sign in via "upstream provider" (Keycloak user `erin`; passwords `KC_USER_*` in `.env`) | Signed in as a local identity mapped from the upstream `(iss, sub)` | Federated SSO; upstream tokens never reach the browser |
| 11 | Sign in as `victor` and try "New project" | Hidden or refused (403) | Viewer role limits |
| 12 | Browser dev tools: Application, storage | No access token, ID token or refresh token in localStorage; in BFF mode, only an HttpOnly cookie | No tokens at rest in the browser |

Automated equivalents (Playwright, real Chromium): `LocalSignInIT`, `FederatedSignInIT`, `CrossApplicationSsoIT`, `LogoutIT`, `PatManagementUiIT`, `BusinessJourneyIT`, `ServiceCallsIT`, `TokenExposureIT`, `RenewalIT`. Run: `scripts/test.sh --suite browser`.
