#!/usr/bin/env bash
# Asserts the Compose topology rules (T020): published ports, Tomcat only on backend, equal in/out ports.
set -euo pipefail
cd "$(dirname "$0")/.."
export GATEWAY_EXCHANGE_SECRET=${GATEWAY_EXCHANGE_SECRET:-check-only}
export SERVICE_A_CLIENT_SECRET=${SERVICE_A_CLIENT_SECRET:-check-only}
cfg=$(docker compose --profile tests config --format json)
python3 -I - "$cfg" <<'PY'
import json, sys
c = json.loads(sys.argv[1]); err = []
pub = sorted(f"{p['published']}:{p['target']}" for s in c['services'].values() for p in s.get('ports', []))
if pub != ['8080:8080']: err.append(f'published ports are {pub}')
for p in [p for s in c['services'].values() for p in s.get('ports', [])]:
    if p.get('host_ip') != '127.0.0.1': err.append('published port must bind to loopback')
    if p['published'] != str(p['target']): err.append(f"published {p['published']} != target {p['target']}")
for name in ('tomcat', 'authorization-server', 'keycloak'):
    service = c['services'][name]
    if list(service['networks']) != ['backend']: err.append(f'{name} must join only backend')
    if service.get('ports'): err.append(f'{name} must publish no port')
if not c['services']['api-gateway'].get('ports'): err.append('Only the Gateway must publish a port')
if not c['networks']['backend'].get('internal'): err.append('backend must be internal')
role = {n: sorted(c['services'][n]['networks']) for n in ('tests-public', 'tests-private', 'tests-cross')}
if role['tests-public'] != ['edge'] or role['tests-private'] != ['backend'] or role['tests-cross'] != ['backend', 'edge']: err.append(f'runner networks {role}')
if err: print('check-compose: FAILED'); [print(' -', e) for e in err]; sys.exit(1)
print('check-compose: OK  published=', pub, ' runners=', role)
PY
