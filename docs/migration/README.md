# Migration guidance: introducing the Gateway into an existing Spring Boot WAR deployment

Audience: a team with several Spring Boot applications packaged as WARs on a shared Tomcat, each validating some mix of bearer tokens today. This is guidance derived from the POC, **not a tested migration plan for your estate**; every step below must be rehearsed in a non-production environment first.

| Document | Content |
|----------|---------|
| [`introducing-the-gateway.md`](introducing-the-gateway.md) | Target shape, prerequisites, what changes and what does not |
| [`authorization-server-changes.md`](authorization-server-changes.md) | Issuer, clients, audiences, exchange policy, PATs |
| [`downstream-changes.md`](downstream-changes.md) | Adopting the shared starter: dependency, properties, scopes, caller allowlist |
| [`frontend-changes.md`](frontend-changes.md) | SPA and BFF adoption, redirects, logout |
| [`gradual-migration.md`](gradual-migration.md) | From original bearer-token validation to internal-token validation, per service |
| [`rollout-and-rollback.md`](rollout-and-rollback.md) | Recommended production rollout sequence and rollback at each step |
| [`../production-hardening-backlog.md`](../production-hardening-backlog.md) | What the POC deliberately leaves out |

The short version of the same guidance is in [`../migration-guidance.md`](../migration-guidance.md).
