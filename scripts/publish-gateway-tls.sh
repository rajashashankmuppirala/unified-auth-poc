#!/bin/sh
# Install a validated leaf and key in the Gateway's Docker-local TLS volume.
set -eu

source_dir=/tls-source
volume=/tls-volume
version=${GATEWAY_TLS_VERSION:-$(readlink "$source_dir/current")}
case "$version" in
    leaf.*/*|leaf.*..*|leaf.) echo "Invalid Gateway certificate version." >&2; exit 1 ;;
    leaf.*) ;;
    *) echo "Invalid Gateway certificate version." >&2; exit 1 ;;
esac

test -s "$source_dir/$version/gateway.crt"
test -s "$source_dir/$version/gateway.key"
stage=$(mktemp -d "$volume/.publish.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
cat "$source_dir/$version/gateway.crt" "$source_dir/$version/gateway.key" > "$stage/gateway.pem"
chmod 644 "$stage/gateway.pem"
if ! cmp -s "$stage/gateway.pem" "$volume/gateway.pem"; then
    # A single replacement in the watched directory publishes a matched certificate and key.
    mv -Tf "$stage/gateway.pem" "$volume/gateway.pem"
fi
