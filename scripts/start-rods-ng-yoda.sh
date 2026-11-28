#!/usr/bin/env bash
# Starts 1 rods-ctrl (catalog provider, port 18247 iRODS/TLS + 18088 HTTP),
# 1 rods-mover (resource instance, port 18450 serving Yoda vault), and
# 1 rods-rule-engine (port 18090 loading stock unmodified yoda-ruleset).
set -euo pipefail
REPO=/home/antigravity/rods-ng
LOGDIR=/tmp/yoda-runtime/logs
mkdir -p "$LOGDIR"

eval "$("$REPO/target/release/rods-ctrl" keygen | sed 's/^/export /')"
export DATABASE_URL="postgres://rods:rods_dev_password@127.0.0.1:5433/rods_ng_yoda"
export RODS_ZONE_NAME=tempZone
export RODS_ADMIN_USER=rods
export RODS_ADMIN_PASSWORD=rods
export RODS_PAM_DEV_PASSWORD=test
export RODS_ALLOW_NATIVE_DEV=1
export RODS_INTERNAL_SECRET="${RODS_INTERNAL_SECRET:-$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')}"

SOCKDIR=/tmp/yoda-runtime/run
mkdir -p "$SOCKDIR"
RULE_UDS="$SOCKDIR/rule-engine.sock"
CTRL_UDS="$SOCKDIR/ctrl-internal.sock"
rm -f "$RULE_UDS" "$CTRL_UDS"

# 1. Start rods-mover (1 resource instance)
RODS_MOVER_BIND=127.0.0.1:18450 \
RODS_VAULT_ROOT=/tmp/yoda-runtime/vault \
  "$REPO/target/release/rods-mover" >"$LOGDIR/mover.log" 2>&1 &
echo $! >"$LOGDIR/mover.pid"

# 2. Start rods-rule-engine (stock unmodified yoda-ruleset, 4 pre-forked workers over UDS)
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

# 3. Start rods-ctrl (1 catalog provider instance: HTTP 18088 + iRODS/TLS 18247 + internal UDS)
RODS_CTRL_BIND=0.0.0.0:18088 \
RODS_IRODS_BIND=0.0.0.0:18247 \
RODS_IRODS_TLS_CERT=/tmp/yoda-runtime/certs/server.crt \
RODS_IRODS_TLS_KEY=/tmp/yoda-runtime/certs/server.key \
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
echo "rods-ng Yoda stack UP (ctrl=18247/18088, mover=18450, rule-engine=unix://$RULE_UDS x${RODS_RULE_ENGINE_WORKERS:-4})"
wait
