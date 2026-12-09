# PAT creation and use

```bash
scripts/demo.sh pat
```

Real output (the PAT value is a development credential created for the demo and is **not** reproduced here):

```
creating a PAT limited to project:read and report:read (the value is shown once)
/api/projects: PAT and OAuth responses are identical
/api/reports:  PAT and OAuth responses are identical
downstream view with the PAT:   mechanism=pat, principalType=user, scopes=[project:read], audience=service-a, actor=api-gateway, certificateBound=false
PAT write attempt (not in its scopes) -> 403
PAT managing PATs                     -> 403
listing: metadata only (id, name, lookupId, scopes, status), never the value or a hash
```

By hand (see `specs/001-unified-auth-gateway/contracts/curl-examples.md`):

```bash
USER_ACCESS_TOKEN=$(scripts/demo.sh token alice)
curl -sS --cacert $CA -H "Authorization: Bearer $USER_ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"ci","scopes":["project:read"]}' https://app-a.uagp.test:8443/api/pats        # the only time the value is returned
read -rs PAT        # paste it; it is not stored on the server
curl -sS --cacert $CA -H "Authorization: Bearer $PAT" https://app-a.uagp.test:8443/api/projects
```

Design: [`../security/pat-security-design.md`](../security/pat-security-design.md). Tests: `PatManagementIT`, `PatAuthenticationIT`, `PatOAuthParityIT`.
