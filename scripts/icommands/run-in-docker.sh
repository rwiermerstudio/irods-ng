#!/usr/bin/env bash
# Run test_icommands.sh with stock iCommands 4.3.4 in a container on the host network.
# usage: run-in-docker.sh <workdir from start-stack.sh> [script [args...]]
# (script defaults to test_icommands.sh)
# ICMD_IMAGE overrides the image (default: built from Dockerfile.icommands-4.3).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); W=$(realpath "$1"); shift
CMD="/tests/${1:-test_icommands.sh}"; [ $# -gt 0 ] && shift; for a in "$@"; do CMD+=" $(printf %q "$a")"; done
IMG=${ICMD_IMAGE:-irods-ng-icommands:4.3.4}
if [ -z "${ICMD_IMAGE:-}" ] && ! docker image inspect "$IMG" >/dev/null 2>&1; then
  docker build -q -t "$IMG" -f "$HERE/Dockerfile.icommands-4.3" "$HERE" >/dev/null
fi
docker run --rm --network host -v "$W:$W:ro" -v "$HERE:/tests:ro" \
  -e ICMD_ADMIN_PASSWORD="${ICMD_ADMIN_PASSWORD:-rodspass}" "$IMG" \
  bash -c "mkdir -p ~/.irods && cp '$W/irods_environment.json' ~/.irods/ && $CMD"
