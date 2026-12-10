#!/usr/bin/env bash
# Exercise live TLS reload and the core workflow on the running local HTTPS stack.
source "$(dirname "$0")/demo-lib.sh"

work_dir=$(mktemp -d)
probe_pid=
cleanup() {
    if [ -n "$probe_pid" ]; then
        : > "$work_dir/stop"
        wait "$probe_pid" || true
    fi
    rm -rf "$work_dir"
}
trap cleanup EXIT

leaf_file=infrastructure/gateway-tls/out/serving/current/gateway.crt
gateway_identity() {
    local container_id
    container_id=$(docker compose ps -q api-gateway)
    [ -n "$container_id" ] || { echo "Start the demo Gateway first." >&2; return 1; }
    docker inspect --format '{{.Id}} {{.State.Pid}} {{.State.StartedAt}} {{.RestartCount}}' "$container_id"
}
file_fingerprint() {
    openssl x509 -in "$1" -outform DER | openssl dgst -sha256 -r | awk '{print $1}'
}
served_fingerprint() {
    python3 - "$EDGE_CA" "$GW_PORT" "$1" <<'PY'
import hashlib
import socket
import ssl
import sys

ca_file, port, hostname = sys.argv[1:]
context = ssl.create_default_context(cafile=ca_file)
with socket.create_connection(("127.0.0.1", int(port)), timeout=3) as tcp:
    with context.wrap_socket(tcp, server_hostname=hostname) as tls:
        print(hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest())
PY
}
probe() {
    as_curl --fail --max-time 5 -o /dev/null "$AS/.well-known/openid-configuration" &&
        gw_curl --fail --max-time 5 -o /dev/null -H "Authorization: Bearer $token" "$GW/api/reports"
}

gateway_before=$(gateway_identity)
ca_before=$(file_fingerprint "$EDGE_CA")
leaf_before=$(served_fingerprint app-a.uagp.localhost)
if [ "$leaf_before" != "$(file_fingerprint "$leaf_file")" ]; then
    echo "The running Gateway must serve the current local leaf before the rotation test." >&2
    exit 1
fi
token=$(machine_token)
[ -n "$token" ] || { echo "Could not obtain the demo machine token." >&2; exit 1; }
probe
(
    while [ ! -f "$work_dir/stop" ]; do
        probe || { echo "HTTPS discovery or authenticated API probe failed during rotation." >&2; exit 1; }
        printf '.\n' >> "$work_dir/probes"
        sleep 0.2
    done
) &
probe_pid=$!
for _ in {1..20}; do
    [ ! -s "$work_dir/probes" ] || break
    sleep 0.2
done
[ -s "$work_dir/probes" ] || { echo "The rotation probe did not start." >&2; exit 1; }

./scripts/gateway-cert.sh --rotate
expected_leaf=$(file_fingerprint "$leaf_file")
[ "$leaf_before" != "$expected_leaf" ] || { echo "Rotation did not generate a new leaf." >&2; exit 1; }

serving_new_leaf=false
deadline=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
    if live_leaf=$(served_fingerprint app-a.uagp.localhost 2>"$work_dir/handshake-error") &&
       [ "$live_leaf" = "$expected_leaf" ]; then
        serving_new_leaf=true
        break
    fi
    sleep 0.2
done
if [ "$serving_new_leaf" != true ]; then
    echo "Gateway did not pick up the new certificate within 30 seconds." >&2
    cat "$work_dir/handshake-error" >&2
    exit 1
fi

for host in app-b auth idp bff; do
    [ "$(served_fingerprint "$host.uagp.localhost")" = "$expected_leaf" ]
done
probe
: > "$work_dir/stop"
wait "$probe_pid"
probe_pid=
[ "$(file_fingerprint "$EDGE_CA")" = "$ca_before" ]
[ "$(gateway_identity)" = "$gateway_before" ] || { echo "Gateway restarted during rotation." >&2; exit 1; }
printf 'Old leaf SHA-256: %s\nNew leaf SHA-256: %s\n' "$leaf_before" "$expected_leaf"
printf 'Gateway process and CA unchanged. %s probe rounds succeeded during rotation.\n' "$(wc -l < "$work_dir/probes" | tr -d ' ')"

# The PAT demo prints a disposable credential. Keep it in the protected temporary directory.
core_status=0
./scripts/demo.sh core > "$work_dir/core.log" 2>&1 || core_status=$?
sed -nE '/^############|^STEP FAILED|^DELETE \/api\/pats\/.* -> 204|^HTTP\/[^ ]+ 401/p' "$work_dir/core.log" |
    sed -E 's#DELETE /api/pats/[^ ]+#DELETE /api/pats/<id>#'
[ "$core_status" -eq 0 ]
grep -qE '^DELETE /api/pats/.* -> 204' "$work_dir/core.log"
grep -qE '^HTTP/[^ ]+ 401' "$work_dir/core.log"
[ "$(gateway_identity)" = "$gateway_before" ] || { echo "Gateway restarted during the core workflow." >&2; exit 1; }
echo "Gateway certificate rotation and core workflow passed."
