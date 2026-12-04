#!/usr/bin/env bash
set -euo pipefail
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; exit 1; }

if [ -f /build/ca.crt ] && [ -d /etc/pki/ca-trust/source/anchors ]; then
  cp /build/ca.crt /etc/pki/ca-trust/source/anchors/ && update-ca-trust
fi

echo "== install on a clean $TARGET"
if [ "$TARGET" = noble ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl /dist/yoda-admin_*.deb /dist/yoda-ruleset_*.deb /dist/yoda-portal_*.deb >/tmp/install.log 2>&1 \
    || { tail -30 /tmp/install.log; fail "apt install"; }
else
  dnf -q -y install /dist/yoda-admin-*.rpm /dist/yoda-ruleset-*.rpm /dist/yoda-portal-*.rpm >/tmp/install.log 2>&1 \
    || { tail -30 /tmp/install.log; fail "dnf install"; }
fi
pass "packages installed with their distro dependencies"

yoda-admin --version | grep -q "release 2" && pass "yoda-admin runs: $(yoda-admin --version)"
yoda-admin config validate >/dev/null && pass "default /etc/yoda/yoda.yml is valid"
for s in flask_secret_key irods_admin_password; do
  [ -f /etc/yoda/secrets/$s ] || fail "secret $s not generated"
done
[ "$(stat -c %a /etc/yoda/secrets/irods_admin_password)" = 600 ] && pass "generated secrets are 0600"
[ -f /etc/yoda/generated/ruleset/rules_uu.cfg ] && [ -f /etc/yoda/generated/portal/flask.cfg ] \
  && pass "postinst rendered rules_uu.cfg and flask.cfg"
[ "$(stat -c %a /etc/yoda/generated/ruleset/rules_uu.cfg)" = 640 ] && pass "rules_uu.cfg (holds secrets) is 0640"
grep -q "SECRET_KEY = _secret('flask_secret_key')" /etc/yoda/generated/portal/flask.cfg \
  && ! grep -q "$(cat /etc/yoda/secrets/flask_secret_key)" /etc/yoda/generated/portal/flask.cfg \
  && pass "flask.cfg holds no secret value"

echo "== the ruleset reads the rendered config with its own parser"
python3 - <<'PY' || fail "ruleset config parse"
import importlib.util
spec = importlib.util.spec_from_file_location("cfg", "/usr/share/yoda/ruleset/util/config.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
c = m.config
assert not c._loading_errors, c._loading_errors
assert c.resource_primary == ["irodsResc"], c.resource_primary
assert c.environment == "production"
print("PASS ruleset util/config.py loaded /usr/share/yoda/ruleset/rules_uu.cfg without errors")
PY

echo "== vendored ruleset dependencies import with the system Python ($(python3 -V))"
python3 -c "
import site; site.addsitedir('/usr/lib/yoda/ruleset/site-packages')
import jsonschema, deepdiff, orjson, psutil, magic, iteration_utilities, persistqueue, redis, dateutil, jinja2, jsonavu
" && pass "ruleset dependencies import" || fail "ruleset dependencies import"
[ -s /usr/share/yoda/ruleset/rules-uu.re ] && pass "rules-uu.re compiled at build time ($(wc -l < /usr/share/yoda/ruleset/rules-uu.re) lines)"
grep -q 'msiSetDefaultResc("irodsResc","forced")' /etc/yoda/generated/ruleset/core.re && pass "core.re rendered with the default resource"

echo "== a config error is caught before anything restarts"
cp /etc/yoda/yoda.yml /tmp/yoda.yml.bak
printf 'ruleset:\n  no_such_option: 1\n  smtp_password: x\n' > /etc/yoda/yoda.d/50-bad.yml
if yoda-admin config validate 2>/tmp/err; then fail "invalid config accepted"; fi
grep -q "no_such_option: not an option of the installed ruleset" /tmp/err && grep -q "smtp_password: secrets belong" /tmp/err \
  && pass "validate rejects unknown ruleset options and secrets in yoda.yml"
rm /etc/yoda/yoda.d/50-bad.yml

echo "== drop-in override and re-render"
printf 'portal:\n  title: Test Portal\nzone:\n  default_resource: demoResc\n' > /etc/yoda/yoda.d/10-site.yml
yoda-admin config render >/dev/null
grep -q "PORTAL_TITLE_TEXT = 'Test Portal'" /etc/yoda/generated/portal/flask.cfg \
  && grep -q "resource_primary *= 'demoResc'" /etc/yoda/generated/ruleset/rules_uu.cfg \
  && pass "yoda.d drop-ins override yoda.yml in every rendered file"

echo "== the portal starts as a non-root service and serves the login page"
chmod 0711 /etc/yoda/secrets
su -s /bin/sh yoda-portal -c "YODA_PORTAL_RUN_DIR=/tmp/yoda-portal-run yoda-admin portal run" >/tmp/portal.log 2>&1 &
for i in $(seq 1 60); do
  code=$(curl -s -o /tmp/login.html -w '%{http_code}' -H 'X-Forwarded-Proto: https' http://127.0.0.1:8080/user/gate || true)
  [ "$code" = 200 ] && break; sleep 1
done
[ "$code" = 200 ] || { tail -40 /tmp/portal.log; fail "portal login gate (HTTP $code)"; }
grep -qi "Test Portal\|yoda" /tmp/login.html && pass "portal serves the login gate /user/gate (HTTP 200) as user yoda-portal"
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/static/img/logo.svg || true)
code2=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/assets/img/logo.svg || true)
echo "info: static probes /static -> $code, /assets -> $code2"
kill %1 2>/dev/null || true; sleep 1

echo "== jobs"
yoda-admin jobs list | grep -q "copy-to-vault" && pass "job catalogue ($(yoda-admin jobs list | grep -c ' on$') enabled)"

echo "== reinstall is idempotent, remove keeps configuration and secrets"
if [ "$TARGET" = noble ]; then
  apt-get install -y -qq --reinstall /dist/yoda-admin_*.deb /dist/yoda-ruleset_*.deb /dist/yoda-portal_*.deb >/dev/null 2>&1
  apt-get remove -y -qq yoda-portal yoda-ruleset yoda-admin >/dev/null 2>&1
else
  dnf -q -y reinstall /dist/yoda-admin-*.rpm /dist/yoda-ruleset-*.rpm /dist/yoda-portal-*.rpm >/dev/null 2>&1
  dnf -q -y remove yoda-portal yoda-ruleset yoda-admin >/dev/null 2>&1
fi
[ -f /etc/yoda/yoda.d/10-site.yml ] && [ -f /etc/yoda/secrets/flask_secret_key ] && [ ! -e /usr/share/yoda/portal/app.py ] \
  && pass "removed code, kept /etc/yoda configuration and secrets"
echo "ALL PASSED ($TARGET)"
