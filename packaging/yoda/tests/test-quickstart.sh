#!/bin/bash
# End-to-end test of the quickstart: clean init, first start, zone bootstrap, idempotent
# re-run, health checks, and a portal login plus ruleset API calls through the TLS edge.
# Usage: tests/test-quickstart.sh [--keep]   (needs images from build/build-images.sh)
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
qs="$here/quickstart"
port="${YODA_HTTPS_PORT:-8443}"
export YODA_HTTPS_PORT="$port"
cd "$qs"
fail() { echo "FAIL: $*"; docker compose logs --tail 40 provider portal || true; exit 1; }
docker compose down -v >/dev/null 2>&1 || true
rm -rf config
./yoda init >/dev/null
[ "$(stat -c '%a %u' config/secrets/flask_secret_key)" = "600 10001" ] || fail "flask_secret_key mode/owner"
./yoda up >/dev/null 2>&1
echo "waiting for services to become healthy"
for i in $(seq 1 90); do
  st="$(docker compose ps --format '{{.Service}} {{.Health}}')"
  if ! grep -qv ' healthy$' <<<"$(grep -E '^(provider|jobs|portal|db) ' <<<"$st")"; then break; fi
  sleep 5
  [ "$i" = 90 ] && fail "not healthy: $st"
done
./yoda admin zone status | tee /tmp/zs.txt | grep -q "\"pending\": \[\]" || fail "zone not at latest version: $(cat /tmp/zs.txt)"
./yoda admin zone upgrade | grep -q "changes: 0" || fail "zone upgrade not idempotent"
./yoda admin check --zone || fail "yoda-admin check"
docker compose logs jobs | grep -q "jobs enabled" || fail "job scheduler did not start"
python3 "$here/tests/portal-smoke.py" "https://localhost:$port" config/secrets/irods_admin_password | tee /tmp/smoke.txt
grep -q '^api 200 {"status":"ok"' /tmp/smoke.txt || fail "portal API call"
echo "QUICKSTART PASSED"
[ "${1:-}" = "--keep" ] || docker compose down -v >/dev/null
