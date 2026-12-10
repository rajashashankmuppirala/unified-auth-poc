# Unified Authentication Gateway — certificate-free POC

This branch runs the entire local flow over HTTP. It generates **no TLS certificates or truststores**. The Authorization Server still signs JWTs with an RSA private key and publishes the public key as JWKS. A JWT signing key does not require an X.509 certificate. The POC keeps the private JWK in a separate Docker volume with owner-only file permissions.

Use this variant on a trusted developer machine with disposable demo data. HTTP carries passwords, client secrets, session cookies, and tokens without encryption. Compose publishes only Spring Cloud Gateway on `127.0.0.1:8080` by default. The Gateway serves both Angular apps, routes API requests, and proxies an allowlist of browser-facing sign-in routes to the Authorization Server and Keycloak. Both identity servers and Tomcat stay on the private Docker backend network.

## Run the demo

Requires Docker with Compose v2. The command-line demo also uses Bash, curl, jq, Python 3, and OpenSSL for generating the **PKCE challenge**.

```bash
scripts/build.sh
scripts/start.sh
scripts/demo.sh core
```

| Component | Address |
|---|---|
| App A | `http://app-a.uagp.localhost:8080` |
| App B | `http://app-b.uagp.localhost:8080` |
| Authorization Server sign-in via Gateway | `http://auth.uagp.localhost:8080` |
| Keycloak sign-in via Gateway | `http://idp.uagp.localhost:8080` |
| Private token, introspection and Identity API | `http://auth.uagp.internal:9101`, backend network only |
| Tomcat services | `http://tomcat.uagp.internal:8082`, backend network only |

If you ran an earlier version of this branch, sign in again and update OAuth clients to use the issuer on port `8080`. JWTs issued at the old `:9100` issuer URL fail issuer validation.

Open App A and sign in as `alice` using `USER_ALICE_PASSWORD` from the generated and ignored `.env`. Open App B in the same browser to demonstrate central SSO. For the upstream login, choose Keycloak and use `erin` with `KC_USER_ERIN_PASSWORD`. The `.localhost` origins let browsers use local secure-context APIs without installing a CA. Start with `UAGP_BFF=true scripts/start.sh` to try the BFF at `http://bff.uagp.localhost:8080`. Its session cookie is host-only and HttpOnly, and CSRF protection still applies.

The machine-client demo reads published reports. The PAT demo creates a scoped token, compares its reads to an OAuth token, revokes it, and shows the next request returning `401`. In App A, open a project and generate a report to exercise delegation from Service A to Service B. The report preserves the user as subject and records Service A as the actor.

The Compose project is `uagp-http`. It uses separate containers, networks, database volumes, and signing-key storage from the original mTLS demo. `scripts/stop.sh` stops this stack and preserves the data.

## What each hop verifies

1. **Browser or machine → Gateway.** The browser loads the Angular app and signs in using authorization code with PKCE through the Gateway. The public issuer is `http://auth.uagp.localhost:8080`. The Gateway routes OAuth discovery, login, and federation traffic to fixed backend origins. Introspection, the Identity API, and Keycloak administration stay private. An automation client uses its own secret. The Gateway accepts a valid external JWT for `gateway-api` or introspects a PAT.
2. **Gateway → Authorization Server.** The Gateway uses `client_secret_basic` with a generated secret on the private listener. The Authorization Server checks the source credential and the client, audience, and scope policy before issuing a short-lived internal JWT. Service A uses a separate secret when exchanging a token for Service B or requesting a machine token.
3. **Gateway or Service A → service.** The caller sends an internal bearer JWT. The service validates the signature, issuer, expiry, internal token type, exact audience, allowed client and actor claims, plus route and ownership permissions. The external credential stays at the Gateway. For delegation, Service A sends a new token addressed to Service B.

| Property | This branch | Original mTLS design |
|---|---|---|
| Encryption in transit | Local HTTP | TLS on browser and internal hops |
| Workload authenticates at token issuance | Separate OAuth client secrets on the private listener | Workload certificate presented to the Authorization Server |
| Service verifies who may use a token | Signed audience, scope, client and actor claims | Same JWT checks plus independent workload identity from the TLS connection |
| Copied internal token | Can be reused by a caller that can reach the service until expiry | The service also checks the presenting workload certificate. Optional certificate binding ties the token to an exact certificate |
| Maintenance | Rotate secrets and JWT signing keys as needed | Also manage certificate issuance, trust distribution, renewal, and reload |

### Downstream route allowlist

| Downstream route | Required signed `client_id` | Additional checks |
|---|---|---|
| Service A routes and Service B's normal report and admin routes | `api-gateway` | Route scopes, roles, and resource policy |
| Service B `GET /api/internal/delegation/reports` | `service-a` | Delegated `report:read` scope and report visibility |
| Service B `POST /api/internal/delegation/reports/generate` | `service-a` | Delegated `report:generate` scope and a user principal |
| Service B `POST /api/internal/reports/rebuild` | `service-a` | `report:system` and the Service A machine principal |

Service B defaults every other path to the Gateway. The internal paths have no Gateway route. Service A exchanges its incoming JWT for a fresh Service B token before calling the dedicated delegation paths. A valid Service A token carrying the right scope still gets `403` on the normal routes, and a Gateway token gets `403` on the internal paths.

The audience identifies **which service should accept the token**. The issuer identifies **who signed it**. The signed client and actor claims describe the caller at issuance. This branch has no independent proof of which workload is presenting that bearer token on the HTTP connection.

### Direct testing on localhost

The token allowlist is configurable in the service's `platform.security` settings. For Service B, `allowed-callers` lists the signed client IDs its JWT decoder accepts, `default-caller` selects the caller for ordinary paths, and `caller-routes` sets exceptions per path. Rebuild the WAR and image after changing those settings. Adding a client ID to the list only works if the Authorization Server is also configured to issue that client a token for the service.

For direct testing, keep the JWT policy and explicitly opt in to publishing Tomcat on loopback with the optional Compose file. The default Compose stack publishes only the Gateway. The default hostname is `reports.uagp.localhost` and the default host port is `18082`. The override attaches Tomcat to a dedicated Docker bridge so Docker can publish the shared connector. Both service WARs are reachable on the loopback port. The private Authorization Server listener stays on the backend network.

```bash
docker compose -f docker-compose.yml -f docker-compose.direct.yml up -d --wait tomcat
docker compose --profile tests build tests-private
scripts/demo.sh direct
```

The demo maps the hostname to `127.0.0.1` and sends three requests to Service B. Expect `401` with no token, `401` with an external token for the Gateway, and `200` with an internal token for Service B issued to `api-gateway`. To use a different hostname, set `UAGP_DIRECT_HOST` for the demo. To change the port, set `UAGP_DIRECT_PORT` for both Compose and the demo. The hostname controls where the test connects. Choosing a hostname cannot grant access or replace a signed caller claim.

Restore the default private-only connector with `docker compose up -d --wait tomcat`.

## Production trade-off

You can avoid **application-managed certificates** by using managed HTTPS at ingress and having your platform handle internal transport encryption and workload identity. OAuth client secrets or platform workload identity can authenticate clients to the Authorization Server. Those credentials alone do not add proof of possession to a downstream bearer request. For that guarantee, use platform-managed mTLS with peer identity checks or implement sender-constrained tokens with a mechanism such as DPoP.

A deployment with **zero certificates anywhere** would need a different authenticated, encrypted transport to replace HTTPS. This branch demonstrates the authorization flow without that transport and is intended for loopback-only development.

## Verification

```bash
scripts/test.sh --suite unit
scripts/test.sh --suite ui
scripts/test.sh --suite public
scripts/test.sh --suite private
scripts/test.sh --suite cross
scripts/test.sh --suite browser
scripts/check-boundary.sh
```

The original branch contains the mTLS implementation and its certificate-specific demos. Architecture and security notes written for that implementation may describe controls absent from this branch.
