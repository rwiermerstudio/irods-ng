#!/usr/bin/env bash
# E2E check: rods-ctrl behind PgBouncer in *transaction* pooling mode.
#
# Starts a private PgBouncer (pool_mode=transaction, max_prepared_statements
# enabled, so every transaction may land on a different server connection), runs `rods-ctrl migrate` directly against
# PostgreSQL and `rods-ctrl serve` through PgBouncer with RODS_DB_PGBOUNCER=1,
# then drives a concurrent CLI/GenQuery2/login workload and checks for
# prepared statement errors.
#
# Requires: a reachable PostgreSQL, PgBouncer >= 1.21 on PATH, release binaries.
# Env: PG_HOST PG_PORT PG_USER PG_PASSWORD PG_DB (defaults match docker-compose.yml)
#      BIN (default target/release), PGB_PORT (default 16432)
#      PGB_MAX_PREPARED (default 200; set 0 to reproduce the
#      `prepared statement "sqlx_s_N" does not exist` failure)
#      BYPASS_PGBOUNCER=1 runs the same workload directly against PostgreSQL
set -euo pipefail
export RUST_BACKTRACE=0

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${BIN:-$REPO/target/release}"
PG_HOST="${PG_HOST:-127.0.0.1}"
PG_PORT="${PG_PORT:-5433}"
PG_USER="${PG_USER:-rods}"
PG_PASSWORD="${PG_PASSWORD:-rods_dev_password}"
PG_DB="${PG_DB:-rods_ng}"
PGB_PORT="${PGB_PORT:-16432}"
CTRL_PORT="${CTRL_PORT:-18188}"
MOVER_PORT="${MOVER_PORT:-18550}"
ADMIN_PW="pgb_admin_pass_123"

WORK="$(mktemp -d)"
chmod 0700 "$WORK"
mkdir -p "$WORK/creds" "$WORK/sock" "$WORK/vault" "$WORK/home"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "${KEEP_WORK:-0}" = 1 ]; then echo "work dir kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

# --- PgBouncer (transaction mode with protocol-level prepared statement support)
printf '"%s" "%s"\n' "$PG_USER" "$PG_PASSWORD" >"$WORK/userlist.txt"
cat >"$WORK/pgbouncer.ini" <<EOF
[databases]
$PG_DB = host=$PG_HOST port=$PG_PORT dbname=$PG_DB

[pgbouncer]
listen_addr = 127.0.0.1
listen_port = $PGB_PORT
unix_socket_dir =
auth_type = scram-sha-256
auth_file = $WORK/userlist.txt
pool_mode = transaction
max_prepared_statements = ${PGB_MAX_PREPARED:-200}
default_pool_size = 10
max_client_conn = 200
query_wait_timeout = 30
logfile = $WORK/pgbouncer.log
pidfile = $WORK/pgbouncer.pid
EOF
PGB_ARGS=()
if [ "$(id -u)" = 0 ]; then
  # PgBouncer refuses to run as root (local container runs); drop to nobody.
  mkdir -p "$WORK/pgb"
  sed -i "s#$WORK/pgbouncer.log#$WORK/pgb/pgbouncer.log#; s#$WORK/pgbouncer.pid#$WORK/pgb/pgbouncer.pid#" "$WORK/pgbouncer.ini"
  chown -R nobody "$WORK/pgb" "$WORK/userlist.txt" "$WORK/pgbouncer.ini"
  chmod 0711 "$WORK"
  PGB_ARGS=(-u nobody)
fi
pgbouncer "${PGB_ARGS[@]}" "$WORK/pgbouncer.ini" &
PIDS+=($!)
for _ in $(seq 1 50); do
  (exec 3<>"/dev/tcp/127.0.0.1/$PGB_PORT") 2>/dev/null && break
  sleep 0.1
done

PGB_URL="postgres://$PG_USER:$PG_PASSWORD@127.0.0.1:$PGB_PORT/$PG_DB"
DIRECT_URL="postgres://$PG_USER:$PG_PASSWORD@$PG_HOST:$PG_PORT/$PG_DB"

# --- Secrets + keys -----------------------------------------------------------
KEYGEN_OUT="$("$BIN/rods-ctrl" keygen)"
CTRL_PUB="$(echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PUBLIC_KEY=/{print $2}')"
MOVER_PUB="$(echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PUBLIC_KEY=/{print $2}')"
(
  umask 0177
  echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PRIVATE_KEY=/{print $2}' >"$WORK/creds/ctrl_private_key"
  echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PRIVATE_KEY=/{print $2}' >"$WORK/creds/mover_private_key"
  printf '%s\n' "$DIRECT_URL" >"$WORK/creds/migrate_database_url"
  if [ "${BYPASS_PGBOUNCER:-0}" = 1 ]; then SERVE_URL="$DIRECT_URL"; else SERVE_URL="$PGB_URL"; fi
  printf '%s\n' "$SERVE_URL" >"$WORK/creds/database_url"
  printf '%s\n' "$ADMIN_PW" >"$WORK/creds/admin_password"
)
export CREDENTIALS_DIRECTORY="$WORK/creds"

# --- Migrate directly against PostgreSQL, then serve through PgBouncer ----------
"$BIN/rods-ctrl" migrate --zone-name tempZone --admin-user rods \
  --database-url-file "$WORK/creds/migrate_database_url"
export RODS_DB_PGBOUNCER=1

RODS_MOVER_BIND="127.0.0.1:$MOVER_PORT" \
RODS_VAULT_ROOT="$WORK/vault" \
RODS_CTRL_PUBLIC_KEY="$CTRL_PUB" \
  "$BIN/rods-mover" &
PIDS+=($!)

RODS_CTRL_BIND="127.0.0.1:$CTRL_PORT" \
RODS_MOVER_PUBLIC_KEY="$MOVER_PUB" \
RODS_INTERNAL_UDS="$WORK/sock/ctrl-internal.sock" \
RODS_ZONE_NAME=tempZone \
RODS_DB_MAX_CONNS=10 \
  "$BIN/rods-ctrl" serve >"$WORK/ctrl.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 100); do
  curl -sf "http://127.0.0.1:$CTRL_PORT/healthz" >/dev/null && break
  sleep 0.2
done
curl -s --fail-with-body "http://127.0.0.1:$CTRL_PORT/healthz" >/dev/null || { echo "rods-ctrl not healthy"; tail -20 "$WORK/ctrl.log"; exit 1; }

API="http://127.0.0.1:$CTRL_PORT"
login() {
  local body
  body="$(curl -s --fail-with-body -X POST "$API/v1/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"rods\",\"password\":\"$ADMIN_PW\",\"zone_name\":\"tempZone\"}")" \
    || { echo "login failed: $body" >&2; return 1; }
  printf '%s' "$body" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])'
}
TOKEN="$(login)"

curl -s --fail-with-body -X POST "$API/v1/resources" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"name\":\"pgbResc\",\"kind\":\"unixfilesystem\",\"mover_url\":\"http://127.0.0.1:$MOVER_PORT\",\"vault_path\":\"$WORK/vault\"}"
echo

export HOME="$WORK/home"
CLI="$BIN/rods-cli"
"$CLI" iinit --endpoint "$API" --zone tempZone --user rods --password "$ADMIN_PW"
"$CLI" imkdir /tempZone/home/rods/pgb
printf 'hello through pgbouncer\n' >"$WORK/sample.txt"

# --- Concurrent workload -------------------------------------------------------
# Keep RODS_DB_MAX_CONNS <= default_pool_size: some handlers query the pool while
# holding a transaction, which deadlocks if PgBouncer has no spare server conn.
FAILS=0
run_bg() { "$@" >/dev/null 2>>"$WORK/errors.log" || echo x >>"$WORK/failures"; }
for i in $(seq 1 4); do
  (
    run_bg "$CLI" iput -R pgbResc "$WORK/sample.txt" "/tempZone/home/rods/pgb/f$i.txt"
    for _ in $(seq 1 5); do
      run_bg "$CLI" ils /tempZone/home/rods/pgb
      run_bg login
      run_bg curl -s --fail-with-body -X POST "$API/v1/query" -H "Authorization: Bearer $TOKEN" \
        -H 'Content-Type: application/json' \
        -d '{"query":"SELECT COLL_NAME, DATA_NAME WHERE COLL_NAME LIKE '"'"'/tempZone/home/rods%'"'"'"}'
    done
    run_bg "$CLI" iget "/tempZone/home/rods/pgb/f$i.txt" "$WORK/out$i.txt"
  ) &
done
wait_jobs() { for j in $(jobs -p); do case " ${PIDS[*]} " in *" $j "*) ;; *) wait "$j" || true ;; esac; done; }
wait_jobs

[ -f "$WORK/failures" ] && FAILS="$(wc -l <"$WORK/failures")"
for i in $(seq 1 4); do
  cmp -s "$WORK/sample.txt" "$WORK/out$i.txt" || { echo "content mismatch for f$i"; FAILS=$((FAILS + 1)); }
done
if grep -qiE 'prepared statement .* (does not exist|already exists)' "$WORK/ctrl.log" "$WORK/errors.log" 2>/dev/null; then
  echo "prepared statement errors in logs"
  FAILS=$((FAILS + 1))
fi

if [ "$FAILS" -ne 0 ]; then
  echo "FAIL: $FAILS failures behind PgBouncer transaction mode"
  echo "--- client errors"; tail -20 "$WORK/errors.log" 2>/dev/null || true
  echo "--- rods-ctrl log"; tail -40 "$WORK/ctrl.log"
  exit 1
fi
echo "PASS: rods-ctrl works behind PgBouncer transaction pooling"
