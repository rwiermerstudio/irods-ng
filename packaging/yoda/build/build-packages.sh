#!/usr/bin/env bash
# Build the Yoda core packages for one target distro, in a clean container of that distro.
#   ./build/build-packages.sh noble|el9 [outdir]
# Inputs are pinned in versions.env; sources are fetched at those refs, so a build of
# the same versions.env is the same Yoda code on every distro and in every image.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:?usage: build-packages.sh noble|el9 [outdir]}"
OUT="${2:-$HERE/dist/$TARGET}"
source "$HERE/versions.env"
DOCKER="${DOCKER:-docker}"
NFPM="${NFPM:-$(command -v nfpm || echo "$HOME/go/bin/nfpm")}"
case "$TARGET" in
  noble) IMAGE=ubuntu:24.04 ;;
  el9)   IMAGE=rockylinux/rockylinux:9 ;;
  *) echo "unknown target $TARGET" >&2; exit 2 ;;
esac

SRC="$HERE/.cache/src"
mkdir -p "$SRC" "$OUT"
fetch() {  # repo ref dir
  if [ ! -d "$SRC/$3/.git" ]; then git clone -q "https://github.com/UtrechtUniversity/$1.git" "$SRC/$3"; fi
  git -C "$SRC/$3" fetch -q --depth 1 origin "refs/tags/$2:refs/tags/$2" 2>/dev/null || git -C "$SRC/$3" fetch -q origin "$2"
  git -C "$SRC/$3" checkout -q "$2"
}
fetch yoda-ruleset "$YODA_RULESET_REF" yoda-ruleset
fetch yoda-portal "$YODA_PORTAL_REF" yoda-portal
fetch yoda "$YODA_ANSIBLE_REF" yoda

# Optional: an extra CA the build container must trust (a TLS-intercepting proxy).
CA_ARGS=()
if [ -n "${BUILD_CA_BUNDLE:-}" ]; then CA_ARGS=(-v "$BUILD_CA_BUNDLE:/build/ca.crt:ro"); fi

$DOCKER run --rm "${CA_ARGS[@]}" \
  -v "$HERE:/build/src/packaging:ro" \
  -v "$SRC:/build/sources:ro" \
  -v "$OUT:/build/out" \
  -v "$NFPM:/usr/local/bin/nfpm:ro" \
  --env-file "$HERE/versions.env" \
  -e TARGET="$TARGET" -e HOST_UID="$(id -u)" \
  "$IMAGE" bash /build/src/packaging/build/inside.sh
ls -l "$OUT"
