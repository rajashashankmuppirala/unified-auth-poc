# Migration guidance (summary)

Full guidance: [`migration/README.md`](migration/README.md). The five things to get right, in the order to do them:

1. **Adopt the starter** in each service: dependency, `platform.security.*` properties (issuer, JWKS, own audience, allowed callers, own scopes, role), certificate requirement. No property can disable validation.
2. **Register audiences and callers**: one audience per service; the Gateway (and a service that delegates) listed in `allowed-callers`; a service's authorities come only from its own scopes.
3. **Cut over in this order**: Authorization Server and certificates, Gateway in observation, one service at a time (dual acceptance bounded in time), browsers, scripts, then remove the old paths and public exposure of Tomcat.
4. **Roll back by routing**, never by weakening validation; keep the previous WAR for a release.
5. **Plan the hardening** the POC leaves out: managed keys, rate limiting, durable audit, certificate automation, process isolation.
