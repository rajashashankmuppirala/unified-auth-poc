# Frontend changes

| Choice | When | Notes |
|--------|------|-------|
| **Direct SPA with PKCE** | Fastest to adopt; no server session | Token in memory for 300 s; no refresh token; a reload re-authorizes silently while the central session lasts; XSS can use the token |
| **BFF** | Where token theft by script must be reduced | The Gateway is a confidential client and keeps tokens server-side; the browser holds an HttpOnly `__Host-` cookie; CSRF applies; sessions need sticky routing or a shared store to scale |

Changes in both: register the redirect URIs exactly; send the Authorization header only to `/api/**` (SPA) or use `/ui-api/**` with the CSRF header (BFF); handle 401 by re-authorizing, never by prompting the user for a token; never put tokens in `localStorage`, `sessionStorage` or URLs; implement the two logout levels the product needs (this app / everywhere) and explain which tokens survive (see `revocation-behavior.md`); use a strict Content-Security-Policy.

The POC's `sample-ui` shows both modes with the same screens (`docs/browser-authentication-modes.md`).
