# Extension guide: adding an authentication mechanism

**Claim (FR-053, UC-14): a new external authentication mechanism changes only the Gateway and the Authorization Server. Downstream services, and the shared starter they use, do not change.**

## Why this holds

A service sees one thing: an internal JWT signed by the Authorization Server, with a fixed claim set (`docs/architecture/token-claims.md`). Whether the user typed a password, used a PAT, signed in
through Keycloak, or (new) presented an API key, the service receives the same token shape, and its validators check issuer, audience, type, `token_use`, caller and scope. The starter has no
sign-in, issuance or mechanism logic; `StarterDependencyRulesTest` checks the starter's dependencies and packages against the forbidden set (no authorization-server, no PAT, no sign-in classes).

## Design sketch: an `api-key` mechanism (not implemented; the POC proves the claim by the PAT mechanism, which was added after the services existed and required no service change)

| Step | Where | Change |
|------|-------|--------|
| 1. Store and verify keys | Authorization Server | A key table and a verifier next to `PersonalAccessToken` handling (keyed hash, never raw storage) |
| 2. Expose it for the Gateway | Authorization Server | Extend the introspection endpoint to recognise the key prefix (or add a sibling endpoint), still limited to the Gateway client |
| 3. Accept it as an exchange subject | Authorization Server | Add a `subject_token_type` URN and a resolver returning subject, scopes and a source reference; add the audience and scope rows to the exchange policy |
| 4. Recognise it at the edge | Gateway | Add a credential extractor to the external-credential filter chain, and list the mechanism on routes that should accept it in the route table (`jwt, pat, api-key`) |
| 5. Record it | Both | `auth_method=api_key` claim value and audit events |
| 6. Tests | Test module | Authentication, revocation, scope and negative cases beside `PatAuthenticationIT` |
| Services | **none** | No code, no configuration, no redeploy |

## What does change

* Documentation: matrices (scope table, route table), `token-claims.md` (`source_type`, `auth_method` values), threat model.
* If the mechanism needs a new claim consumed by services (for example a new `tenant` rule), that is a contract change and needs a new ADR. Avoid it: put such data in `scope` or existing claims.

## Rules to keep while extending

1. The Gateway never forwards the external credential; it forwards only the internal token it was issued.
2. Never let the new credential skip the exchange or the source-revalidation step.
3. An invalid credential of the new kind must answer 401 and must never start an interactive login.
4. Add the leak scanner pattern for the new credential shape to `LeakScanner` and `scripts/scan-logs.sh`.
