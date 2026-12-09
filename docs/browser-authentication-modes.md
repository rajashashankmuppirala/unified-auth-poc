# Two ways for a browser to authenticate: direct SPA and BFF

Both modes run the same screens against the same APIs, the same Authorization Server and the same single sign-on. They differ in **who holds the OAuth tokens**. Direct SPA mode is served
on `app-a.uagp.test` and `app-b.uagp.test`; BFF mode on `bff.uagp.test` and exists only when the stack is started with `UAGP_BFF=true`. A banner on every page says which mode it is in and
links to the other. Both can be signed in at once, and signing in to one uses the other's central session.

| | Direct SPA (PKCE, token in the browser) | BFF (the Gateway is the OAuth client) |
|---|---|---|
| **OAuth client** | Public client `spa-app-a` / `spa-app-b`; no secret exists | Confidential client `gateway-bff`; secret held only by the Gateway process |
| **Who exchanges the code** | The browser (`POST /oauth2/token` from page script) | The Gateway, server-side, on the callback |
| **What the browser holds** | The access token in JavaScript memory; transient state, nonce and verifier in `sessionStorage` while redirecting | A `__Host-uagp-bff` session cookie (Secure, HttpOnly, SameSite=Lax) and a readable `XSRF-TOKEN` cookie. **No OAuth token of any kind** |
| **Calls to the API** | `Authorization: Bearer` on `/api/**` | The cookie on `/ui-api/**`; the Gateway attaches the server-side token to its own pipeline |
| **Session management** | None server-side: the token's life (300 s) is the session; a reload loses it | Server session: 30 min idle, 8 h absolute, then sign in again |
| **Renewal** | No refresh token. A full-page authorization request, silent while the central session lasts; after a reload the app does it automatically | Server-side refresh-token rotation 30 s before expiry, invisible to the page; if refresh fails the session ends (401) |
| **Logout** | "Sign out of this app" revokes this app's token (RFC 7009), central session stays. "Sign out everywhere" ends the central session and revokes nothing (tokens expire within 300 s) | One "Sign out": revokes the server-side tokens, ends the session, then central logout through a one-time link. PATs untouched in both |
| **Scaling** | Stateless Gateway: any instance serves any request | Sessions live in the Gateway's memory: needs sticky routing or a shared session store to scale out (not built here) |
| **XSS exposure** | Script injected into the page can read the in-memory access token and use it (until it expires or is revoked). Strict CSP (no inline script, no third-party script) reduces the chance | Injected script cannot read any token or the session cookie. It **can** still make same-origin calls while the page is open, using the session: XSS is not neutralised, token theft is |
| **CSRF** | Not applicable to the bearer API: cookies are never read, so a forged cross-site request carries no credential | Applicable: the cookie is sent automatically, so changes need `X-XSRF-TOKEN` equal to the `XSRF-TOKEN` cookie (Angular does this); SameSite=Lax is a second layer |
| **Third-party cookie / browser-policy sensitivity** | None (no cookies) | Same-site first-party cookies only, so unaffected here, but any cross-site embedding would break it |
| **Direct API use (scripts, curl)** | Bearer or PAT on `/api/**` | The session API is for the page: `/ui-api/**` ignores an Authorization header and never redirects scripts (401 JSON). Scripts still use `/api/**` |

## Where each rule is enforced

* `/api/**` (stateless chain): bearer or PAT only, cookies ignored, no session ever created, CSRF not applicable.
* `/ui-api/**`, `/bff/**` (BFF session chain, bff host only): session cookie plus CSRF, JSON failures only; `/ui-api/x` is the same route table, authorization, header allow-lists and exchange as `/api/x`.
* `/oauth2/authorization/**`, `/login/oauth2/code/**` (interactive chain, bff host only): the only place a redirect is returned.
* `/actuator/**` (restricted administrative chain): health is open, metrics need the operations credential.

## What this POC does not claim

BFF mode does not make XSS harmless, only token theft harder; sessions are in-memory (single instance); and a refresh token held server-side is a long-lived credential the Gateway process must protect.
