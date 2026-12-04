#!/usr/bin/env bash
# Install, configure, run, re-install and remove the packages in a clean container.
#   tests/test-packages.sh noble|el9 [distdir]
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:?usage: test-packages.sh noble|el9 [distdir]}"
DIST="${2:-$HERE/dist/$TARGET}"
DOCKER="${DOCKER:-docker}"
case "$TARGET" in
  noble) IMAGE=ubuntu:24.04 ;;
  el9)   IMAGE=rockylinux/rockylinux:9 ;;
esac
CA_ARGS=()
if [ -n "${BUILD_CA_BUNDLE:-}" ]; then CA_ARGS=(-v "$BUILD_CA_BUNDLE:/build/ca.crt:ro"); fi
$DOCKER run --rm "${CA_ARGS[@]}" -v "$DIST:/dist:ro" -v "$HERE/tests:/tests:ro" -e TARGET="$TARGET" \
  "$IMAGE" bash /tests/inside-test-packages.sh
