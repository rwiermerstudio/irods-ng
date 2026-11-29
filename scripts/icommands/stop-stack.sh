#!/usr/bin/env bash
# Stop a stack started by start-stack.sh (the catalog and credentials stay).
# usage: stop-stack.sh <workdir>
set -uo pipefail
W=$(realpath -m "$1")
for p in ctrl rule_engine mover mover2; do
  [ -f "$W/$p.pid" ] && kill "$(cat "$W/$p.pid")" 2>/dev/null
done
for port in 1247 18088 18450 18451; do
  for _ in $(seq 1 100); do (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null || break; sleep 0.1; done
done
rm -f "$W"/sock/*.sock "$W"/*.pid
