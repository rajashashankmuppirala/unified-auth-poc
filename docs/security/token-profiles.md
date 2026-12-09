# Token profiles

Four profiles, all JWS `RS256`, header `typ=at+jwt` and `kid`. Claim-level detail: [`../architecture/token-claims.md`](../architecture/token-claims.md).

| Profile | Subject | Audience | Lifetime | `act` | Refresh token | Who accepts it |
|---------|---------|----------|----------|-------|---------------|----------------|
| A. External user | `usr_<uuid>` | `gateway-api` | 300 s | none | none (SPA); rotated server-side for the BFF client only | Gateway |
| B. External machine | client id | `gateway-api` | 300 s | none | none | Gateway |
| C. Internal user | `usr_<uuid>` | one service | at most 120 s and never beyond the source | gateway, or service-a above gateway when delegated | none | the one service |
| D. Internal machine | client id | one service | at most 120 s | gateway when it came through the Gateway; none for service-a's own `report:system` token | none | the one service |
| PAT (not a JWT) | owner | n/a: introspected by the Gateway | chosen 1 to 90 days | n/a | n/a | Gateway only |

## Validation each side performs

| Check | Gateway (external) | Service starter (internal) |
|-------|--------------------|----------------------------|
| Signature `RS256` only (`none` and key-confusion refused) | yes | yes |
| `typ = at+jwt` | yes | yes |
| `iss` equals the Authorization Server issuer | yes | yes |
| `exp`, `nbf` (30 s skew) | yes | yes |
| `aud` | `gateway-api` | own audience, exactly one |
| `token_use` | `external` | `internal` |
| Allowed caller (`client_id`) | n/a | list in configuration |
| Presenter certificate matches `client_id` / `act.sub` | n/a | always |
| `cnf.x5t#S256` equals presenter certificate | n/a | when binding is on |

Evidence: `ExternalTokenProfileIT`, `InternalTokenValidationTest`, `ResourceServerRejectionIT`, `CertificateBindingIT`.
