#!/usr/bin/env bash
# Runs inside a clean container of the target distro. Never run on a host.
set -euo pipefail
: "${TARGET:?}" "${YODA_VERSION:?}"
S=/build/sources
P=/build/src/packaging
ST=/build/stage
rm -rf "$ST"; mkdir -p "$ST"

trust_extra_ca() {
  [ -f /build/ca.crt ] || return 0
  if [ -d /etc/pki/ca-trust/source/anchors ]; then
    cp /build/ca.crt /etc/pki/ca-trust/source/anchors/build-extra.crt && update-ca-trust
  else
    :  # apt fetches over plain HTTP with signed indexes; pip uses PIP_CERT below
  fi
  export PIP_CERT=/build/ca.crt SSL_CERT_FILE=/build/ca.crt
}

echo "== build dependencies ($TARGET)"
if [ "$TARGET" = noble ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null
  trust_extra_ca
  apt-get install -y -qq --no-install-recommends python3 python3-venv python3-dev gcc make rsync \
    apache2-dev libmagic1 libsqlcipher-dev ca-certificates >/dev/null
  PY_RULESET=/usr/bin/python3; PY_PORTAL=/usr/bin/python3.12; PKG=deb; ARCH=amd64
else
  trust_extra_ca
  dnf -q -y install python3 python3-devel python3.12 python3.12-devel gcc make rsync httpd-devel file-libs \
    redhat-rpm-config >/dev/null
  PY_RULESET=/usr/bin/python3; PY_PORTAL=/usr/bin/python3.12; PKG=rpm; ARCH=x86_64
fi
VER="$YODA_VERSION-$YODA_PKG_RELEASE"

echo "== yoda-admin"
mkdir -p "$ST/admin/usr/lib/yoda/admin"
rsync -a --exclude __pycache__ "$P/yoda-admin/yoda_admin" "$ST/admin/usr/lib/yoda/admin/"
echo "$VER" > "$ST/admin/VERSION"

echo "== yoda-ruleset $YODA_RULESET_REF (Python $($PY_RULESET -V))"
R="$ST/ruleset/usr/share/yoda/ruleset"
mkdir -p "$R"
rsync -a --exclude .git --exclude .github --exclude tests --exclude unit-tests "$S/yoda-ruleset/" "$R/"
make -s -C "$R" rules-uu.re
echo "$VER" > "$R/VERSION"
$PY_RULESET -m venv /tmp/pipvenv-ruleset
/tmp/pipvenv-ruleset/bin/pip install -q --upgrade pip
/tmp/pipvenv-ruleset/bin/pip install -q --no-compile --target "$ST/ruleset/usr/lib/yoda/ruleset/site-packages" \
  -r "$R/requirements.txt"
# Yoda's iRODS core.re, with the default resource filled in by `yoda-admin config render`.
sed -e '1{/ansible_managed/d}' -e 's/{{ *irods_default_resc *}}/@DEFAULT_RESC@/g' \
  "$S/yoda/roles/irods_icat/templates/core.re.j2" > "$ST/ruleset/core.re.in"
# Yoda's patched genquery.py for the Python rule engine (roles/irods_genquery).
cp "$S/yoda/roles/irods_genquery/files/genquery.py" "$ST/ruleset/genquery.py"
if grep -q '{{' "$ST/ruleset/core.re.in"; then echo "core.re.j2 has unhandled template variables" >&2; exit 1; fi

echo "== yoda-portal $YODA_PORTAL_REF (Python $($PY_PORTAL -V))"
W="$ST/portal/usr/share/yoda/portal"
mkdir -p "$W"
rsync -a --exclude .git --exclude .github --exclude unit-tests "$S/yoda-portal/" "$W/"
echo "$VER" > "$W/VERSION"
# The virtualenv is built at its final path so its scripts and paths are correct when installed.
$PY_PORTAL -m venv /usr/lib/yoda/portal/venv
/usr/lib/yoda/portal/venv/bin/pip install -q --upgrade pip
/usr/lib/yoda/portal/venv/bin/pip install -q --no-compile -r "$W/requirements.txt"
mkdir -p "$ST/portal/usr/lib/yoda/portal"
cp -a /usr/lib/yoda/portal/venv "$ST/portal/usr/lib/yoda/portal/"
find "$ST" -name __pycache__ -type d -prune -exec rm -rf {} +

echo "== packages ($PKG)"
export PKG_ARCH=$ARCH
cd "$P/nfpm"
for c in yoda-admin yoda-ruleset yoda-portal; do
  nfpm pkg --packager "$PKG" --config "$c.yaml" --target /build/out/ >/dev/null
done
chown -R "${HOST_UID:-0}" /build/out
ls -l /build/out
