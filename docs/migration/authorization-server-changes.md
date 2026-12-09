# Authorization Server changes

1. **Canonical issuer.** Pick one public HTTPS issuer URL and use it everywhere (discovery, `iss`, redirects). The POC proves the same issuer is seen from the host, the edge network and the private network (`IssuerConsistencyIT`, `scripts/demo.sh discovery`). Split-horizon names break validation.
2. **Audiences.** Register one audience per service (`service-a`), one for the external API (`gateway-api`), and one for administration (`identity-api`). Each token has exactly one. Services accept only their own (`audience-matrix.md`).
3. **Client registrations.** Browser apps as public clients with PKCE `S256` and exact redirect URIs and no secret; a BFF (if used) as a confidential client; automation clients with `client_credentials` and the smallest scope; the Gateway and services as certificate-authenticated clients. Compare configuration with the matrix in a test (`ClientRegistrationMatrixTest` is the model).
4. **Scopes and roles.** Define the scope list and which roles may hold which (`scope-matrix.md`). Effective scope is always the intersection of credential, principal, client, target and operation.
5. **Exchange policy.** Allow the Gateway to exchange external tokens and PATs for each service audience with the scopes listed; allow a service to delegate only to the services it must call; refuse everything else. Expose the exchange endpoint **only** on a private listener with client-certificate authentication.
6. **PATs (optional but recommended for scripts).** Store only a keyed hash, show once, bound by the creator's scopes, maximum lifetime 90 days, Gateway-only introspection (`pat-security-design.md`).
7. **Federation.** Map upstream identities by `(issuer, subject)` only; never by e-mail; ignore upstream roles; keep upstream tokens inside the issuer.
8. **Keys.** The POC generates a signing key at startup into a volume. Production needs managed keys with rotation and overlapping `kid`s (backlog item 3).
