# Gradual migration from original bearer-token validation to internal-token validation

Goal: no big bang. A service can accept both token families for a bounded time, one service at a time.

| Stage | Service accepts | Gateway | Exit criterion |
|-------|-----------------|---------|----------------|
| 0 | Its original tokens | Not in the path | Baseline tests pass |
| 1 | Original tokens only; Gateway deployed in **pass-through** observation (route table loaded, no enforcement difference) | In the path, forwarding the original credential unchanged | Route table complete; metrics show no unlisted paths |
| 2 | **Both**: original tokens, and internal tokens (a second chain validated by the starter, selected by issuer and audience) | Exchanges for services marked migrated; others pass through | Migrated service has zero original-token traffic for a full release cycle |
| 3 | Internal tokens only | Exchanges; no pass-through | Remove the old validation code and configuration |
| 4 | Internal tokens, binding on, cache optional | Same | Hardening items scheduled |

Rules while both are accepted:

* Never let a token of one family satisfy the other's checks: separate issuers, separate audiences, separate decoders. Add a test that an original token is refused on the internal chain and vice versa (`ResourceServerRejectionIT` is the model).
* The Gateway must never forward an original credential to a service marked migrated, and never fall back to forwarding it when an exchange fails (a failed exchange is an error: `GatewayErrorsIT`).
* Remove the dual-acceptance code in a dated, tracked change; do not leave it indefinitely. The POC itself does **not** implement dual acceptance; this stage is a recommendation.
