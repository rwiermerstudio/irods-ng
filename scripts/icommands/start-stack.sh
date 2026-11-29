#!/usr/bin/env bash
# Start a fresh irods-ng stack (rods-mover + rods-ctrl, TLS on :1247, two posix resources
# demoResc and resc2) for testing stock iCommands.
# usage: start-stack.sh <workdir> <database_url> [bindir]
# The rule engine runs with an empty ruleset (ICMD_RULESET_DIR overrides) for irule.
# Writes <workdir>/certs/tls.crt (CA for clients) and <workdir>/irods_environment.json.
set -euo pipefail
W=$(realpath -m "$1"); DB=$2; BIN=${3:-$(dirname "$0")/../../target/release}; BIN=$(realpath "$BIN")
ADMIN_PW=${ICMD_ADMIN_PASSWORD:-rodspass}
mkdir -p "$W"/{creds,sock,vault/demoResc,certs,logs}; chmod 0700 "$W/creds"
export CREDENTIALS_DIRECTORY="$W/creds"
if [ ! -f "$W/creds/ctrl_private_key" ]; then
  "$BIN/rods-ctrl" keygen --out-dir "$W/creds" >/dev/null
  (umask 0177; printf '%s\n' "$DB" >"$W/creds/database_url"; printf '%s\n' "$ADMIN_PW" >"$W/creds/admin_password")
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
    -keyout "$W/creds/tls.key" -out "$W/certs/tls.crt" 2>/dev/null
fi
"$BIN/rods-ctrl" migrate --zone-name tempZone --admin-user rods >"$W/logs/migrate.log" 2>&1
# One mover per resource: replicas keep their physical path, so resources must not share one.
RODS_MOVER_BIND=127.0.0.1:18450 RODS_VAULT_ROOT="$W/vault/demoResc" RODS_CTRL_PUBLIC_KEY_FILE="$W/creds/ctrl_public_key" \
  "$BIN/rods-mover" >"$W/logs/mover.log" 2>&1 &
echo $! >"$W/mover.pid"
mkdir -p "$W/vault/resc2"
RODS_MOVER_BIND=127.0.0.1:18451 RODS_VAULT_ROOT="$W/vault/resc2" RODS_CTRL_PUBLIC_KEY_FILE="$W/creds/ctrl_public_key" \
  "$BIN/rods-mover" >"$W/logs/mover2.log" 2>&1 &
echo $! >"$W/mover2.pid"
RULESET=${ICMD_RULESET_DIR:-$W/ruleset}; mkdir -p "$RULESET"
"${ICMD_PYTHON:-python3}" "$(dirname "$0")/../../crates/rods-rule-engine/server.py" --bind "unix://$W/sock/rule-engine.sock" \
  --ctrl-url "unix://$W/sock/ctrl.sock" --workers 2 --ruleset-dir "$RULESET" >"$W/logs/rule_engine.log" 2>&1 &
echo $! >"$W/rule_engine.pid"
for _ in $(seq 1 150); do [ -S "$W/sock/rule-engine.sock" ] && break; sleep 0.1; done
RODS_CTRL_BIND=127.0.0.1:18088 RODS_IRODS_BIND=0.0.0.0:1247 \
RODS_IRODS_TLS_CERT="$W/certs/tls.crt" RODS_IRODS_TLS_KEY="$W/creds/tls.key" \
RODS_MOVER_PUBLIC_KEY_FILE="$W/creds/mover_public_key" RODS_INTERNAL_UDS="$W/sock/ctrl.sock" RODS_RULE_ENGINE_URL="unix://$W/sock/rule-engine.sock" \
RODS_ZONE_NAME=tempZone RODS_ADMIN_USER=rods RUST_LOG=${RUST_LOG:-info} \
  "$BIN/rods-ctrl" serve >"$W/logs/ctrl.log" 2>&1 &
echo $! >"$W/ctrl.pid"
for p in 18450 18451 18088 1247; do
  for _ in $(seq 1 150); do (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && break; sleep 0.2; done
done
TOKEN=$(curl -sf http://127.0.0.1:18088/v1/auth/login -H 'content-type: application/json' \
  -d "{\"username\":\"rods\",\"zone_name\":\"tempZone\",\"password\":\"$ADMIN_PW\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
for rp in demoResc:18450 resc2:18451; do
  r=${rp%:*}; port=${rp#*:}
  curl -s http://127.0.0.1:18088/v1/resources -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
    -d "{\"name\":\"$r\",\"kind\":\"posix\",\"mover_url\":\"http://127.0.0.1:$port\",\"vault_path\":\"$W/vault/$r\"}" >/dev/null
done
cat >"$W/irods_environment.json" <<JSON
{"irods_host": "localhost", "irods_port": 1247, "irods_user_name": "rods", "irods_zone_name": "tempZone",
 "irods_default_resource": "demoResc", "irods_authentication_scheme": "pam_password",
 "irods_client_server_negotiation": "request_server_negotiation", "irods_client_server_policy": "CS_NEG_REQUIRE",
 "irods_ssl_verify_server": "cert", "irods_ssl_ca_certificate_file": "$W/certs/tls.crt",
 "irods_encryption_key_size": 32, "irods_encryption_salt_size": 8,
 "irods_encryption_num_hash_rounds": 16, "irods_encryption_algorithm": "AES-256-CBC"}
JSON
echo "irods-ng up (workdir $W)"
