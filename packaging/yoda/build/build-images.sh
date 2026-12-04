#!/bin/bash
# Build the yoda-provider and yoda-portal images from the noble packages in dist/noble.
# Usage: build/build-images.sh [registry-prefix]   (e.g. ghcr.io/example/)
# BUILD_CA_BUNDLE=/path/ca.crt adds an extra CA for downloads during the build only.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
. "$here/versions.env"
reg="${1:-}"
tag="${YODA_VERSION}"
secret=()
if [ -n "${BUILD_CA_BUNDLE:-}" ]; then secret=(--secret "id=extra_ca,src=$BUILD_CA_BUNDLE"); fi
for img in provider portal; do
  rm -rf "$here/images/$img/dist" && mkdir -p "$here/images/$img/dist"
  cp "$here"/dist/noble/yoda-admin_*.deb "$here/images/$img/dist/"
  case $img in
    provider) cp "$here"/dist/noble/yoda-ruleset_*.deb "$here/images/$img/dist/" ;;
    portal)   cp "$here"/dist/noble/yoda-portal_*.deb "$here/images/$img/dist/" ;;
  esac
  DOCKER_BUILDKIT=1 docker build "${secret[@]}" \
    --label org.opencontainers.image.version="$tag" \
    -t "${reg}yoda-$img:$tag" "$here/images/$img"
done
echo "built ${reg}yoda-provider:$tag ${reg}yoda-portal:$tag"
