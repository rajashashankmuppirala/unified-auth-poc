#!/usr/bin/env bash
# Asserts the Compose topology rules (T020): published ports, Tomcat only on backend, equal in/out ports.
set -euo pipefail
cd "$(dirname "$0")/.."
export KEYSTORE_PASSWORD=${KEYSTORE_PASSWORD:-check-only}
cfg=$(docker compose --profile tests config --format json)
python3 -I - "$cfg" <<'PY'
import json, sys
c = json.loads(sys.argv[1]); err = []
pub = sorted(f"{p['published']}:{p['target']}" for s in c['services'].values() for p in s.get('ports', []))
if pub != ['8443:8443', '8444:8444', '9000:9000']: err.append(f'published ports are {pub}')
for p in [p for s in c['services'].values() for p in s.get('ports', [])]:
    if p['published'] != str(p['target']): err.append(f"published {p['published']} != target {p['target']}")
if list(c['services']['tomcat']['networks']) != ['backend']: err.append('tomcat must join only backend')
if not c['networks']['backend'].get('internal'): err.append('backend must be internal')
if 'ports' in c['services']['tomcat']: err.append('tomcat must publish no port')
role = {n: sorted(c['services'][n]['networks']) for n in ('tests-public', 'tests-private', 'tests-cross')}
if role['tests-public'] != ['edge'] or role['tests-private'] != ['backend'] or role['tests-cross'] != ['backend', 'edge']: err.append(f'runner networks {role}')
if err: print('check-compose: FAILED'); [print(' -', e) for e in err]; sys.exit(1)
print('check-compose: OK  published=', pub, ' runners=', role)
PY
