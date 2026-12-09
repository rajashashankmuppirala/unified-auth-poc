#!/usr/bin/env bash
# Host-side network boundary check (T089, AC-033, AC-056): the published ports are exactly the approved set, and nothing else answers on the host.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env 2>/dev/null || true; set +a
AS_PORT=${AS_HOST_PORT:-9000}
approved="8443 8444 $AS_PORT"                # Gateway, Keycloak, Authorization Server public listener
ours=$(docker compose ps -q)
published=$(docker inspect $ours --format '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{.HostPort}} {{end}}{{end}}' | tr ' ' '\n' | sed '/^$/d' | sort -un | tr '\n' ' ')
fail=0
for p in $published; do case " $approved " in *" $p "*) ;; *) echo "FAIL: unapproved published port $p"; fail=1 ;; esac; done
for p in $approved; do case " $published " in *" $p "*) ;; *) echo "FAIL: approved port $p is not published"; fail=1 ;; esac; done
echo "published host ports: ${published:-none}   approved: $approved"
# (host port 9001 is not probed: an unrelated container on this machine may own it; what matters is that none of OUR containers publishes it, checked above)
for p in 8080 9443 8081 8082; do
  if (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; then echo "FAIL: host can connect to 127.0.0.1:$p"; fail=1; else echo "ok: nothing answers on host port $p"; fi
done
# Tomcat and the Authorization Server's private port are not published at all
for c in uagp-tomcat-1 uagp-authorization-server-1; do
  ports=$(docker inspect "$c" --format '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{$p}}={{.HostPort}} {{end}}{{end}}')
  case "$c:$ports" in
    uagp-tomcat-1:*) [ -z "$ports" ] && echo "ok: tomcat publishes no port" || { echo "FAIL: tomcat publishes $ports"; fail=1; } ;;
    *) case "$ports" in *9443*|*9001*) echo "FAIL: the Authorization Server publishes a private port: $ports"; fail=1 ;; *) echo "ok: the Authorization Server publishes only its public listener ($ports)" ;; esac ;;
  esac
done
exit $fail
