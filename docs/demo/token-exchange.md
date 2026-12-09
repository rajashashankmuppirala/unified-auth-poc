# Token exchange examples (development credentials)

The exchange endpoint is **workload-only**: it answers only on the Authorization Server's private listener (`https://auth.uagp.internal:9443`, backend network) and only to clients that authenticate with their registered certificate. It is not published to your host, so the executable examples are the integration tests, which run inside the private test runner:

```bash
scripts/test.sh --suite private          # runs ExchangePolicyIT, PrivateListenerIT, PatOAuthParityIT, and the others
```

## Request shape (RFC 8693)

```
POST /oauth2/token      (mutual TLS as api-gateway; client authentication is the certificate)
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<external access token or PAT>
subject_token_type=urn:ietf:params:oauth:token-type:access_token       (PAT: `urn:uagp:params:oauth:token-type:pat`)
audience=service-a            exactly one; `resource` is refused
scope=project:read
```

Response: `access_token` (internal JWT, `aud=service-a`, `act={sub: api-gateway}`), `issued_token_type`, `token_type=Bearer`, `expires_in` (at most 120), `scope`; **no refresh token**.

## What the tests assert (all pass in the gate)

| Case | Expected | Test |
|------|----------|------|
| Gateway exchanges a user token for `service-a` | token signed by the issuer, correct claims, lifetime at most 120 s and not beyond the source | `ExchangePolicyIT.theGatewayExchangesAUserTokenForAServiceATokenAndItIsSignedByTheIssuer` |
| An external client asks for an internal token | refused | `anExternalClientCannotObtainAnInternalProfileEvenOnThePrivateListener` |
| A client that is not the Gateway | refused | `clientsThatAreNotTheGatewayAreRefused` |
| Wrong audience, extra scope, `resource`, `actor_token` | refused in full, never narrowed silently | `audienceAndScopeEscalationAreRefusedInFull`, `malformedRequestsAreInvalidRequests` |
| Source is an ID token, an internal token, an invalid or revoked token | refused | `subjectsThatAreNotExternalAccessTokensAreRefused` |
| A machine token for Service B only with its own scope | accepted / refused accordingly | `aMachineReachesServiceBOnlyWithItsOwnScope` |
| Service A gets a machine token for B; Service B gets nothing | as stated | `serviceAGetsAMachineTokenForServiceBAndServiceBGetsNothing` |
| Delegation A to B: subject kept, actor chain, expiry capped | as stated | `DelegationIT` |

Policy tables: [`../security/exchange-policy.md`](../security/exchange-policy.md).
