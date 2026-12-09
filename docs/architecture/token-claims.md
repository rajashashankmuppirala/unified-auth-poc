# Token Claim Definitions

All access tokens: JWS, `alg=RS256`, header `typ=at+jwt`, header `kid`. Issuer
`https://auth.uagp.test:9000`. Clock skew accepted: 30 s, so a token is accepted until
`exp + 30 s`. Claims come only from validated server-side data, never from request values.

| Claim | Origin | A: external user | B: external machine | C: internal user | D: internal machine |
|-------|--------|------------------|---------------------|------------------|---------------------|
| `iss` | RFC 9068 | ✓ | ✓ | ✓ | ✓ |
| `sub` | RFC 9068 | `usr_…` | client ID | `usr_…` | client ID |
| `aud` | RFC 9068 | `gateway-api` | `gateway-api` | one service | one service |
| `exp`, `iat`, `jti` | RFC 9068 | ✓ | ✓ | ✓ | ✓ |
| `nbf` | RFC 7519 | ✓ | ✓ | ✓ | ✓ |
| `client_id` | RFC 9068 / 8693 | browser or BFF client | machine client | exchanging client | calling client |
| `scope` | RFC 8693 | requested ∩ client ∩ user | requested ∩ client | effective | effective |
| `act` | RFC 8693 | — | — | ✓ (below) | present only if exchanged |
| `cnf.x5t#S256` | RFC 8705 | — | — | binding mode | binding mode |
| `token_use` | custom | `external` | `external` | `internal` | `internal` |
| `principal_type` | custom | `user` | `machine` | `user` | `machine` |
| `origin_client_id` | custom | — | — | first client (`pat` for PAT sources) | calling client |
| `source_type` | custom | — | — | `oauth` or `pat` | `client_credentials` |
| `source_ref` | custom | — | — | authorization ID or PAT ID | authorization ID |
| `auth_method` | custom | `interactive` | `client_credentials` | `interactive`, `pat`, `client_credentials` | `client_credentials` |
| `roles` | custom | ✓ | — | ✓ | — |
| `tenant` | custom | only if configured | | | |

An external machine calling through the Gateway yields profile D with `client_id=api-gateway`,
`act`, and `sub` still the machine.

`origin_client_id` for PAT sources is the literal `pat`, because no OAuth client was involved.

## `act`

```json
{ "sub": "service-a", "act": { "sub": "api-gateway" } }
```

- Gateway exchange: `{"sub":"api-gateway"}`.
- Service A delegation: as shown; the outermost `sub` is the current actor.
- Service A client credentials: no `act`.
- `act` states who is acting. It does not prove who is presenting the token.

## What each validator requires

| Check | Gateway (external) | Starter (internal) |
|-------|--------------------|--------------------|
| Signature, RS256 only | ✓ | ✓ |
| `typ=at+jwt` | ✓ | ✓ |
| `iss`, timestamps | ✓ | ✓ |
| `aud` | `gateway-api` | own audience, exactly one |
| `token_use` | `external` | `internal` |
| `client_id` allowed | — | in `allowed-callers` |
| `scope` / `roles` | route policy | method and resource policy |
| Connection certificate matches `client_id` and `act.sub` | — | always (Phase 2) |
| `cnf` matches connection certificate | — | binding mode |

ID tokens fail on `typ`, `aud`, and `token_use`.

**Identity-API tokens** (audience `identity-api`): `scope` is `pat:manage` or `identity:admin`,
plus, on PAT creation only, the PAT-grantable scopes the source token held.
**Service authority**: a service builds authorities only from its `own-scopes`; scopes carried
for delegation grant nothing there.
