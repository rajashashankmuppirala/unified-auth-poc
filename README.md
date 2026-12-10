# Unified Authentication Gateway — Spring Gateway HTTPS edge

Spring Cloud Gateway is the only public listener. It terminates HTTPS, serves both Angular apps, and routes browser traffic for the Authorization Server and Keycloak. The Authorization Server, Keycloak, and the Tomcat hosting Service A and Service B use HTTP on the private Docker network. Only the Gateway loads a TLS certificate.

```text
Browser / CLI ── HTTPS ── Spring Cloud Gateway
                           ├── app-a and app-b   Angular files and authenticated APIs
                           ├── auth             public OAuth/OIDC and sign-in routes
                           └── idp              Keycloak browser sign-in routes

Gateway ── private HTTP ── Authorization Server (exchange, introspection, Identity API)
Gateway ── private HTTP ── Tomcat (Service A and Service B)
Service A ── private HTTP ── Authorization Server and Service B (delegation)
```

## Run the local demo

Requires Docker with Compose v2, Bash, curl, jq, Python 3, and OpenSSL.

```bash
scripts/build.sh
scripts/start.sh
scripts/demo.sh core
scripts/check-boundary.sh
```

The Compose project is `uagp-edge`. Only the Gateway port, `127.0.0.1:9444`, is published. Each hostname uses that same listener.

| Public URL | Purpose |
|---|---|
| `https://app-a.uagp.localhost:9444` | Angular App A and its APIs |
| `https://app-b.uagp.localhost:9444` | Angular App B and its APIs |
| `https://auth.uagp.localhost:9444` | Canonical OIDC issuer, discovery, login, and public OAuth endpoints |
| `https://idp.uagp.localhost:9444` | Upstream Keycloak browser login |
| `https://bff.uagp.localhost:9444` | Optional BFF UI and session API, enabled by `UAGP_BFF=true scripts/start.sh` |

Setup creates a local CA and a Gateway certificate in the ignored `infrastructure/gateway-tls/out/` directory. The demos trust `ca.crt`. For manual browsing, trust that same CA in a development browser profile or local trust store. The Gateway mounts only its serving material. Setup also generates the development passwords and client secrets in the ignored `.env`.

Open App A and sign in as `alice` with `USER_ALICE_PASSWORD` from `.env`. Open App B in the same browser to see SSO. For upstream sign-in, choose Keycloak and use `erin` with `KC_USER_ERIN_PASSWORD`. To exercise delegation, open a project in App A and generate a report. The report records the user as owner and Service A as actor.

## How sign-in and API routing work

The browser visits the Gateway's `auth` host for authorization code with PKCE. The Gateway routes app-specific sign-in and federation requests to fixed backend origins, preserves form bodies and cookies, and supplies the public HTTPS host and scheme itself. The issuer, redirect URIs, discovery URLs, and browser-facing Keycloak URLs use HTTPS. The private Authorization Server listener still controls token exchange, introspection, and the Identity API. Keycloak's administrative routes stay private.

On an API request, the Gateway verifies the external JWT or introspects the PAT and selects the allowed audience and scopes from the route table. It uses its own OAuth client secret for the private exchange and sends only the resulting internal JWT to Tomcat. Service A uses a separate secret when exchanging a delegated token or obtaining a machine token. Each downstream service verifies the JWT signature using public JWKS fetched from the private Authorization Server endpoint, and compares the issuer claim to the canonical HTTPS issuer.

| Downstream path | Required signed `client_id` |
|---|---|
| Service A and normal Service B report or admin paths | `api-gateway` |
| Service B `/api/internal/delegation/reports` and `/api/internal/delegation/reports/generate` | `service-a` and the corresponding delegated report scope |
| Service B `/api/internal/reports/rebuild` | `service-a` machine token with `report:system` |

## Certificate renewal and deployment

### Rotate the local Gateway certificate

```bash
scripts/gateway-cert.sh --rotate
```

The script issues a new 30-day leaf certificate and key under the same local CA. A short-lived Compose helper atomically replaces a single PEM file containing the matched certificate and key in a Docker volume. The Gateway mounts that volume read-only, and the CA private key stays on the host. Spring Boot watches that directory and refreshes the Gateway's TLS configuration. Clients keep trusting the same CA.

To automate the live verification, run `scripts/test-gateway-cert-rotation.sh` instead. It rotates the certificate, checks the served fingerprint for all five hostnames, compares the Gateway container and process identity, and keeps sending discovery and authenticated report requests during the switch. It then reruns the core demo and checks PAT revocation.

If you already have a running stack from the earlier self-signed setup, initialize the new certificate directory and recreate the Gateway **once** to install the directory mount. Update any development browser trust to `ca.crt`. Subsequent leaf rotations use the same running Gateway.

```bash
scripts/gateway-cert.sh
docker compose up -d --wait api-gateway
```

### Production renewal

For a deployment, mount a CA-issued PEM chain and private key into the Gateway and set `EDGE_CERTIFICATE` and `EDGE_PRIVATE_KEY` to their Spring file locations. Use an ACME client or your platform to renew the certificate before it expires. The Gateway's PEM SSL bundle has `reload-on-update` enabled so embedded Tomcat can reload renewed files. When mounting externally rotated material, mount the containing directory and any symlink targets so the process can see file replacements. Configure the public hostnames, issuer, application redirects, and Keycloak URLs for your deployment. [Spring Boot PEM reload](https://docs.spring.io/spring-boot/reference/features/ssl.html#features.ssl.reloading)

HTTPS covers the client-to-Gateway hop. Private HTTP carries tokens and credentials in cleartext, so keep the backend isolated and use infrastructure-managed encryption if your internal network requires it. The downstream allowlist verifies the signed caller claim. Unlike mTLS, it cannot independently verify the process presenting that token. The Authorization Server's RSA JWT signing key has a separate lifecycle from the Gateway certificate.

The `certificate-free-http` branch runs the local flow entirely over HTTP. The original mTLS implementation demonstrates independent workload identity and optional certificate binding.

## Verification

```bash
scripts/test.sh --suite unit
scripts/test.sh --suite ui
scripts/test.sh --suite public
scripts/test.sh --suite private
scripts/test.sh --suite cross
scripts/test.sh --suite browser
scripts/stop.sh
```
