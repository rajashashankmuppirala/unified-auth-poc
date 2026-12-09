# BFF demonstration

```bash
UAGP_BFF=true scripts/start.sh        # adds https://bff.uagp.test:8443
scripts/demo.sh bff                   # command line, with a cookie jar standing in for the browser
```

In a browser: https://bff.uagp.test:8443, sign in as `alice`, and look at dev tools: one cookie `__Host-uagp-bff` (Secure, HttpOnly, SameSite=Lax), **no tokens in storage**. Real output of the script:

```
1. Anonymous: {"authenticated":false,"mode":"bff"}        GET /ui-api/projects without a session -> 401 (no redirect)
2. Sign in: Gateway redirects to the Authorization Server with PKCE S256 (challenge, state, nonce hidden)
   Set-Cookie: __Host-uagp-bff=<value hidden>; Path=/; Secure; HttpOnly; SameSite=Lax
3. /bff/session -> authenticated, userId, scopes, roles   (never a token)
4. GET  /ui-api/projects                          -> 200
   POST /ui-api/projects, no CSRF header          -> 403
   POST /ui-api/projects, wrong CSRF header       -> 403
   POST /ui-api/projects, matching CSRF header    -> 201
   GET  /api/projects with ONLY the session cookie -> 401 (the bearer API never reads cookies)
5. Logout: one-time central logout ticket (60 s); the old cookie now -> {"authenticated":false,"mode":"bff"}
```

Design and trade-offs: [`../browser-authentication-modes.md`](../browser-authentication-modes.md). Tests: `BffSessionIT`, `BffBrowserIT`, `BffChainTest`. Stop BFF mode with `scripts/start.sh` (no switch).
