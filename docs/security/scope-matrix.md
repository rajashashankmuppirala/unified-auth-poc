# Scope matrix

<!-- Generated from docs/architecture/matrices.md by hand-maintained copy; the matrix there is the source for configuration and tests. If they differ, matrices.md wins and this file is stale. -->

| Scope | USER | VIEWER | ADMIN | Machine-only | PAT allowed |
|-------|------|--------|-------|--------------|-------------|
| `project:read` | ✓ | ✓ | ✓ | | ✓ |
| `project:write` | ✓ | | ✓ | | ✓ |
| `project:admin` | | | ✓ | | ✓ |
| `report:read` | ✓ | ✓ | ✓ | | ✓ |
| `report:generate` | ✓ | | ✓ | | ✓ |
| `report:admin` | | | ✓ | | ✓ |
| `report:system` | | | | ✓ | never |
| `pat:manage` | ✓ | ✓ | ✓ | | never |
| `identity:admin` | | | ✓ | | never |
| `openid`, `profile` | sign-in only; never in internal tokens | | | | never |

Effective scope = credential ∩ principal ∩ exchange client ∩ target ∩ operation. A role never
widens a narrower credential.
