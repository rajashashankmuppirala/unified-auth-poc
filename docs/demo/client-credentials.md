# Client-credentials demonstration

```bash
scripts/demo.sh machine
```

Real output (shortened): a token for `external-automation-client` with scope `report:read`, audience `gateway-api`; then through the Gateway, which exchanges it for a Service B token over mutual TLS:

```
GET /api/reports                   -> 200   (X-UAGP-Exchange: aud=service-b;outcome=issued)
visible report ids: ['rpt-alice-2', 'rpt-carol-1']      (published ones only)
GET /api/reports/rpt-alice-1       -> 404   (a private report is invisible to a machine)
POST /api/reports/generate         -> 403   (a machine may not write)
GET /api/projects                  -> 403   (Service A is out of scope)
no token / tampered token / PAT-shaped string -> 401
```

By hand:

```bash
set -a; . ./.env; set +a; CA=infrastructure/certificates/out/public/server-ca.pem
curl -sS --cacert $CA -u "external-automation-client:$AUTOMATION_CLIENT_SECRET" -d grant_type=client_credentials -d scope=report:read https://auth.uagp.test:9000/oauth2/token
```

The client may request only `report:read`; asking for more is refused. The client cannot call the exchange endpoint. Tests: `ClientCredentialsIT`, `MachineAccessIT`, `ExchangePolicyIT`.
