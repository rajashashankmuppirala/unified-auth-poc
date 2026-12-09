# Claim definitions

The authoritative table is [`../architecture/token-claims.md`](../architecture/token-claims.md); it is not duplicated here to avoid drift. Observed claim sets from a live run (2026-12-09), with
volatile values (`jti`, `iat`, `nbf`, `exp`, `source_ref`) removed:

| Profile | Observed claims |
|---------|-----------------|
| A external user | `aud=[gateway-api]`, `auth_method=interactive`, `client_id=spa-app-a`, `iss`, `principal_type=user`, `roles=[USER]`, `scope=[...]`, `sub=usr_…0001`, `token_use=external` |
| B external machine | `aud=[gateway-api]`, `auth_method=client_credentials`, `client_id=external-automation-client`, `principal_type=machine`, `scope=[report:read]`, `sub=external-automation-client`, `token_use=external` |
| C internal user | `act={sub: api-gateway}`, `aud=[service-a]`, `auth_method=interactive`, `client_id=api-gateway`, `origin_client_id=spa-app-a`, `principal_type=user`, `roles`, `scope` (effective), `source_type=oauth`, `sub=usr_…`, `token_use=internal` |
| E delegated | `act={sub: service-a, act={sub: api-gateway}}`, `aud=[service-b]`, `client_id=service-a`, `origin_client_id=spa-app-a`, `scope=[report:read]`, `sub=usr_…` (still the user) |
| D machine (service-a) | `aud=[service-b]`, `auth_method=client_credentials`, `client_id=service-a`, `origin_client_id=service-a`, `principal_type=machine`, `scope=[report:system]`, `source_type=client_credentials`, `sub=service-a`, no `act` |

Notes: `act` states who is acting, not who presents the token; a service decides authority from its **own scopes** only (ADR-0016); `openid` and `profile` never appear in internal tokens.
