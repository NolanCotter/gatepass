#!/usr/bin/env bash
# Live end-to-end route harness for GatePass managed mode.
#
# Mirrors the manual rig that first validated `shares verify`: a real
# Caddy container on the host network serves a GatePass-managed
# Caddyfile, a wrapper `caddy` binary delegates validate/adapt into that
# container via `docker exec`, and the GatePass daemon applies the
# managed snippet through the admin API. The harness then creates a
# share, verifies the live route refuses anonymous requests, revokes it,
# and checks the route is gone.
#
# Requirements: docker, curl, python3, go. Uses only synthetic values
# (hostname localhost, throwaway local port, no real credentials).
#
# Everything it creates (container, pulled image, temp tree, daemon) is
# removed on exit. Run from anywhere:
#
#   scripts/e2e-route.sh
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d /tmp/gatepass-e2e-route.XXXXXX)
CONTAINER="gatepass-e2e-route-$$"
CADDY_IMAGE="caddy:2-alpine"
DAEMON_PID=""
PULLED_IMAGE=0

log() { printf 'e2e-route: %s\n' "$*"; }

# pick_port prints the preferred port when bindable, otherwise a free
# ephemeral one, so the harness coexists with whatever else is running.
pick_port() {
	python3 - "$1" "$2" <<'PY'
import socket, sys
host, preferred = sys.argv[1], int(sys.argv[2])
def free(p):
    s = socket.socket()
    try:
        s.bind((host, p))
        return True
    except OSError:
        return False
    finally:
        s.close()
if free(preferred):
    print(preferred)
else:
    s = socket.socket()
    s.bind((host, 0))
    print(s.getsockname()[1])
    s.close()
PY
}

HTTPS_PORT=$(pick_port 0.0.0.0 443)
ADMIN_PORT=$(pick_port 127.0.0.1 2019)
AUTH_PORT=$(pick_port 127.0.0.1 8787)
# A non-443 HTTPS port cannot be the bare `localhost` site hostname used
# by share lookups, so include the port in the hostname; forward_auth
# still strips it before the database lookup.
if [ "$HTTPS_PORT" = "443" ]; then
	SHARE_HOST="localhost"
else
	SHARE_HOST="localhost:$HTTPS_PORT"
fi

cleanup() {
	set +e
	if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
		kill "$DAEMON_PID" 2>/dev/null
		wait "$DAEMON_PID" 2>/dev/null
	fi
	docker rm -f "$CONTAINER" >/dev/null 2>&1
	if [ "$PULLED_IMAGE" = "1" ]; then
		docker rmi "$CADDY_IMAGE" >/dev/null 2>&1
	fi
	rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
command -v go >/dev/null || { echo "go is required" >&2; exit 1; }

if ss -ltn 2>/dev/null | grep -qE ":($HTTPS_PORT|$ADMIN_PORT|$AUTH_PORT) "; then
	echo "e2e-route: ports $HTTPS_PORT/$ADMIN_PORT/$AUTH_PORT must be free" >&2
	exit 1
fi

if ! docker image inspect "$CADDY_IMAGE" >/dev/null 2>&1; then
	log "pulling $CADDY_IMAGE"
	docker pull "$CADDY_IMAGE" >/dev/null
	PULLED_IMAGE=1
fi

log "building gatepass"
(cd "$ROOT" && go build -o "$TMP/gatepass" ./cmd/gatepass)

mkdir -p "$TMP/data" "$TMP/snippets" "$TMP/bin"

# Config: managed mode, loopback only, Docker discovery off so the
# harness does not depend on the daemon's containers.
cat >"$TMP/config.yaml" <<EOF
version: 1
installation:
  timezone: UTC
  data_directory: $TMP/data
  listen_address: 127.0.0.1
  listen_port: $AUTH_PORT
proxy:
  provider: caddy
  mode: managed
  caddyfile: $TMP/Caddyfile
  managed_directory: $TMP/snippets
  authorization_upstream: http://127.0.0.1:$AUTH_PORT
  admin_api: http://127.0.0.1:$ADMIN_PORT
security:
  trusted_proxies:
    - 127.0.0.1/32
  default_session_duration: 2h
  default_idle_timeout: 30m
  access_code_attempt_limit: 8
  lockout_duration: 15m
shares:
  default_expiration: 1h
  default_maximum_devices: 2
  require_https: true
discovery:
  docker: false
  docker_socket: /var/run/docker.sock
  allow_manual_services: true
  blocked_service_types: []
EOF

# Exact GatePass-managed Caddyfile (see caddy.Provider.ManagedCaddyfile)
# so EnsureManagedCaddyfile accepts it instead of refusing to overwrite.
# Kept byte-identical: the provider compares contents.
cat >"$TMP/Caddyfile" <<EOF
# GatePass-managed Caddyfile. Do not edit; GatePass regenerates it in managed mode.
{
	admin 127.0.0.1:$ADMIN_PORT
}

import $TMP/snippets/*.caddy
EOF

# Wrapper `caddy` for GatePass: run validate/adapt inside the container.
cat >"$TMP/bin/caddy" <<EOF
#!/bin/sh
exec docker exec "$CONTAINER" caddy "\$@"
EOF
chmod +x "$TMP/bin/caddy"

log "starting caddy container ($CONTAINER)"
docker run -d --name "$CONTAINER" --network host -v "$TMP:$TMP" "$CADDY_IMAGE" \
	caddy run --config "$TMP/Caddyfile" --adapter caddyfile >/dev/null

for _ in $(seq 1 60); do
	if curl -fsS -o /dev/null "http://127.0.0.1:$ADMIN_PORT/config/" 2>/dev/null; then
		break
	fi
	sleep 0.25
done
curl -fsS -o /dev/null "http://127.0.0.1:$ADMIN_PORT/config/" || {
	echo "caddy admin API did not come up; container log:" >&2
	docker logs "$CONTAINER" >&2
	exit 1
}

log "starting gatepass daemon"
PATH="$TMP/bin:$PATH" SSL_CERT_FILE="$TMP/root.crt" "$TMP/gatepass" --config "$TMP/config.yaml" daemon >"$TMP/daemon.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 80); do
	if curl -fsS -o /dev/null "http://127.0.0.1:$AUTH_PORT/_gatepass/health" 2>/dev/null; then
		break
	fi
	sleep 0.25
done
curl -fsS -o /dev/null "http://127.0.0.1:$AUTH_PORT/_gatepass/health" || {
	echo "gatepass daemon did not come up; log:" >&2
	cat "$TMP/daemon.log" >&2
	exit 1
}

SERVICE_ID=$("$TMP/gatepass" --config "$TMP/config.yaml" --json services add \
	--name e2e-upstream --url http://10.0.0.9:8099 | python3 -c 'import json,sys; print(json.load(sys.stdin)["ID"])')
log "service $SERVICE_ID"

CREATE_JSON=$(PATH="$TMP/bin:$PATH" "$TMP/gatepass" --config "$TMP/config.yaml" --json shares create \
	--service "$SERVICE_ID" --hostname "$SHARE_HOST" --expires 30m --approve)
SHARE_ID=$(printf '%s' "$CREATE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
log "share $SHARE_ID created"

[ -s "$TMP/snippets/share_$SHARE_ID.caddy" ] || { echo "managed snippet missing" >&2; exit 1; }

# Caddy provisions the localhost certificate (from its internal CA) when
# the site is first loaded. Force the handshake, then trust the CA root
# for the verification requests.
curl -ksS -o /dev/null "https://$SHARE_HOST/" || true
for _ in $(seq 1 60); do
	if docker cp "$CONTAINER:/data/caddy/pki/authorities/local/root.crt" "$TMP/root.crt" >/dev/null 2>&1; then
		break
	fi
	sleep 0.25
done
[ -s "$TMP/root.crt" ] || { echo "caddy internal root CA not found" >&2; exit 1; }

log "verifying live route refuses anonymous requests"
VERIFY_JSON=$(SSL_CERT_FILE="$TMP/root.crt" PATH="$TMP/bin:$PATH" "$TMP/gatepass" --config "$TMP/config.yaml" --json shares verify "$SHARE_ID")
printf '%s' "$VERIFY_JSON" | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["snippet"]=="ok" and v["route_http"].startswith("ok"), v'

ROUTE=$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' --cacert "$TMP/root.crt" "https://$SHARE_HOST/")
case "$ROUTE" in
302*"/_gatepass/access/$SHARE_ID"*|401*|403*) log "anonymous request gated: $ROUTE" ;;
*) echo "route was not gated: $ROUTE" >&2; exit 1 ;;
esac

log "revoking share"
PATH="$TMP/bin:$PATH" "$TMP/gatepass" --config "$TMP/config.yaml" shares revoke "$SHARE_ID"
[ ! -e "$TMP/snippets/share_$SHARE_ID.caddy" ] || { echo "snippet still present after revoke" >&2; exit 1; }
STATUS=$("$TMP/gatepass" --config "$TMP/config.yaml" --json shares show "$SHARE_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Status"])')
[ "$STATUS" = "revoked" ] || { echo "share status after revoke: $STATUS" >&2; exit 1; }

# With the only site removed, Caddy no longer serves localhost: a 404 or
# a refused/TLS-failed connection both mean the route is gone.
AFTER=$(curl -sSk -o /dev/null -w '%{http_code}' "https://$SHARE_HOST/" 2>/dev/null || true)
case "$AFTER" in
404|000|"") log "route gone after revoke ($AFTER)" ;;
*) echo "route still served after revoke: HTTP $AFTER" >&2; exit 1 ;;
esac

log "PASS: create -> verify -> gated request -> revoke -> route gone"
