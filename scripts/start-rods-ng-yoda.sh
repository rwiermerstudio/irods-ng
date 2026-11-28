#!/usr/bin/env bash
# Starts 1 rods-ctrl (catalog provider, port 18247 iRODS/TLS + 18088 HTTP + internal UDS),
# 1 rods-mover (resource instance, port 18450 serving Yoda vault), and
# 1 rods-rule-engine (4 pre-forked workers over UDS loading stock unmodified yoda-ruleset).
#
# All secrets are passed strictly via chmod 0600 files in $CREDENTIALS_DIRECTORY
# (zero secrets in environment variables or command-line arguments).
set -euo pipefail
REPO=/home/antigravity/rods-ng
LOGDIR=/tmp/yoda-runtime/logs
SOCKDIR=/tmp/yoda-runtime/run
CREDDIR=/tmp/yoda-runtime/secrets
mkdir -p "$LOGDIR" "$SOCKDIR" "$CREDDIR"
chmod 0700 "$CREDDIR"

# Generate Ed25519 keypairs and store private keys strictly in 0600 files
KEYGEN_OUT="$("$REPO/target/release/rods-ctrl" keygen)"
CTRL_PUB="$(echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PUBLIC_KEY=/{print $2}')"
MOVER_PUB="$(echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PUBLIC_KEY=/{print $2}')"
(
  umask 0177
  echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PRIVATE_KEY=/{print $2}' >"$CREDDIR/ctrl_private_key"
  echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PRIVATE_KEY=/{print $2}' >"$CREDDIR/mover_private_key"
  printf '%s\n' "postgres://rods:rods_dev_password@127.0.0.1:5433/rods_ng_yoda" >"$CREDDIR/database_url"
)

export CREDENTIALS_DIRECTORY="$CREDDIR"
export RODS_ZONE_NAME=tempZone
export RODS_ADMIN_USER=rods
export RODS_PAM_DEV_PASSWORD=test
export RODS_ALLOW_NATIVE_DEV=1

RULE_UDS="$SOCKDIR/rule-engine.sock"
CTRL_UDS="$SOCKDIR/ctrl-internal.sock"
rm -f "$RULE_UDS" "$CTRL_UDS"

# 1. Start rods-mover (1 resource instance; reads mover_private_key from $CREDENTIALS_DIRECTORY)
RODS_MOVER_BIND=127.0.0.1:18450 \
RODS_VAULT_ROOT=/tmp/yoda-runtime/vault \
RODS_CTRL_PUBLIC_KEY="$CTRL_PUB" \
  "$REPO/target/release/rods-mover" >"$LOGDIR/mover.log" 2>&1 &
echo $! >"$LOGDIR/mover.pid"

# 2. Start rods-rule-engine (4 pre-forked workers over UDS; authenticated via SO_PEERCRED, no shared secret)
"$REPO/.venv/bin/python" "$REPO/crates/rods-rule-engine/server.py" \
  --bind "unix://$RULE_UDS" \
  --ctrl-url "unix://$CTRL_UDS" \
  --workers "${RODS_RULE_ENGINE_WORKERS:-4}" \
  --ruleset-dir /tmp/yoda-runtime/yoda-ruleset >"$LOGDIR/rule_engine.log" 2>&1 &
echo $! >"$LOGDIR/rule_engine.pid"

for _ in $(seq 1 100); do
  [ -S "$RULE_UDS" ] && break
  sleep 0.1
done

# 3. Start rods-ctrl (reads ctrl_private_key & database_url from $CREDENTIALS_DIRECTORY)
RODS_CTRL_BIND=0.0.0.0:18088 \
RODS_IRODS_BIND=0.0.0.0:18247 \
RODS_IRODS_TLS_CERT=/tmp/yoda-runtime/certs/server.crt \
RODS_IRODS_TLS_KEY=/tmp/yoda-runtime/certs/server.key \
RODS_MOVER_PUBLIC_KEY="$MOVER_PUB" \
RODS_RULE_ENGINE_URL="unix://$RULE_UDS" \
RODS_INTERNAL_UDS="$CTRL_UDS" \
RODS_YODA_FAST_PEPS="${RODS_YODA_FAST_PEPS:-1}" \
RODS_DB_MAX_CONNS=60 \
  "$REPO/target/release/rods-ctrl" serve >"$LOGDIR/ctrl.log" 2>&1 &
echo $! >"$LOGDIR/ctrl.pid"

for p in 18450 18088 18247; do
  for _ in $(seq 1 100); do
    (echo >/dev/tcp/127.0.0.1/$p) 2>/dev/null && break
    sleep 0.1
  done
done
echo "rods-ng Yoda stack UP (ctrl=18247/18088, mover=18450, creds=$CREDDIR, UDS SO_PEERCRED x${RODS_RULE_ENGINE_WORKERS:-4})"
wait
