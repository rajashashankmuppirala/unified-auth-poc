#!/usr/bin/env bash
# Renders the Keycloak realm from the template, filling @@NAME@@ placeholders from .env (T018, SEC-007).
# The output is git-ignored; no secret ever appears in a tracked file.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || { echo ".env missing: run scripts/setup.sh" >&2; exit 1; }
mkdir -p infrastructure/identity-provider/out
python3 -I - <<'PY'
import json, re, sys
env = {}
for line in open('.env'):
    line = line.strip()
    if line and not line.startswith('#') and '=' in line:
        k, v = line.split('=', 1); env[k] = v
tpl = open('infrastructure/identity-provider/realm.template.json').read()
missing = sorted(set(re.findall(r'@@([A-Z0-9_]+)@@', tpl)) - set(k for k, v in env.items() if v))
if missing: sys.exit('missing values in .env: ' + ', '.join(missing))
out = re.sub(r'@@([A-Z0-9_]+)@@', lambda m: env[m.group(1)], tpl)
json.loads(out)  # must stay valid JSON
open('infrastructure/identity-provider/out/uagp-http-realm.json', 'w').write(out)
print('realm rendered: infrastructure/identity-provider/out/uagp-http-realm.json')
PY
