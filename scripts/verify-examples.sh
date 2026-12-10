#!/usr/bin/env bash
# T184 (FR-054): runs the bash blocks of specs/.../contracts/curl-examples.md EXACTLY as written against the running stack, records the HTTP status of every curl call (in order), and compares
# them with the "# expect: <status>" comments of the document. Host names are mapped to 127.0.0.1 with curl's --connect-to, so /etc/hosts is not needed; certificate and hostname
# verification stay ON. Exits non-zero on any difference.
set -uo pipefail
cd "$(dirname "$0")/.."
DOC=specs/001-unified-auth-gateway/contracts/curl-examples.md
[ -f .env ] || { echo ".env missing: run scripts/setup.sh"; exit 1; }
command -v jq >/dev/null || { echo "jq is required"; exit 1; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
python3 -I - "$DOC" "$WORK" <<'PY'
import re, sys
doc, work = sys.argv[1], sys.argv[2]
text = open(doc).read()
blocks = re.findall(r"```bash\n(.*?)```", text, re.S)
script = "\n".join(blocks)
open(work + "/examples.sh", "w").write(script)
open(work + "/expect.txt", "w").write("\n".join(re.findall(r"^# expect: (\d{3})\s*$", script, re.M)) + "\n")
PY
cat > "$WORK/run.sh" <<RUN
set +e
curl() { # real curl, same arguments, plus: map the documented host names to this machine and record the status of the call
  local h; h=\$(mktemp)
  command curl --connect-to "auth.uagp.test:9000:127.0.0.1:8443" --connect-to "auth.uagp.test:8443:127.0.0.1:8443" --connect-to "app-a.uagp.test:8443:127.0.0.1:8443" -D "\$h" "\$@"
  local rc=\$?
  grep -E '^HTTP/' "\$h" | tail -1 | awk '{print \$2}' >> "$WORK/actual.txt"
  rm -f "\$h"
  return \$rc
}
$(cat "$WORK/examples.sh")
RUN
: > "$WORK/actual.txt"
out=$(bash "$WORK/run.sh" 2>&1); rc=$?
want=($(grep -E '^[0-9]{3}$' "$WORK/expect.txt"))
got=($(grep -E '^[0-9]{3}$' "$WORK/actual.txt"))
fail=0
echo "calls expected: ${#want[@]}   calls made: ${#got[@]}"
n=${#want[@]}; [ ${#got[@]} -gt $n ] && n=${#got[@]}
for ((i=0;i<n;i++)); do
  w=${want[$i]:-none}; g=${got[$i]:-none}
  if [ "$w" = "$g" ]; then echo "  call $((i+1)): $g ok"; else echo "  call $((i+1)): expected $w, got $g   <-- DIFFERENT"; fail=1; fi
done
if [ $fail -ne 0 ]; then echo "$out" | sed 's/eyJ[A-Za-z0-9_.-]*/[jwt]/g; s/pat_[0-9a-f]*_[A-Za-z0-9_-]*/[pat]/g' | tail -15; echo "EXAMPLES FAILED"; exit 1; fi
echo "EXAMPLES VERIFIED: every documented call returned the documented status"
