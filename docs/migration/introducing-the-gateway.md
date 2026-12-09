# Introducing the Gateway

## Target shape

Callers (browsers, scripts, machines) reach one Gateway. The Gateway validates the external credential, applies a route policy, obtains a short-lived single-audience internal token from the Authorization Server, and calls the service over mutual TLS. Services trust only internal tokens signed by that issuer.

## What does **not** change

* Business code, entity model and database of each application.
* Method-level authorization annotations, **if** they check scopes or roles that the new internal token still carries (map them first; see `downstream-changes.md`).
* The WAR packaging and the shared Tomcat (the POC keeps one JVM; see the limitations on isolation).

## What changes

| Area | Change | Size |
|------|--------|------|
| Edge | Public traffic goes to the Gateway; Tomcat and the Authorization Server's workload listener leave the public network | Network and DNS |
| Issuer | One Authorization Server issues tokens (user, machine, PAT, exchange) | New component, or re-use of an existing issuer extended with the exchange grant |
| Services | Replace local token validation with the starter's internal-token validation | One dependency and a few properties per service |
| Identity | Users and roles live with the issuer; services stop mapping identities | Data migration |
| Clients | Browser apps change to PKCE (or BFF); scripts move to PATs or client credentials | Per client |

## Prerequisites to confirm first

1. A list of every current caller and how it authenticates (bearer tokens from which issuer, API keys, basic auth, session cookies).
2. A list of every scope/role the services check, and who needs which.
3. A certificate authority and a way to issue and rotate workload certificates (the POC's generated CAs are for development only).
4. Agreement on one canonical issuer URL and audience names (see `authorization-server-changes.md`).
5. A clock-skew policy (the POC accepts 30 s) and token lifetimes (POC: external 300 s, internal 120 s).
