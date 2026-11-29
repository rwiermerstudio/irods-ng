#!/usr/bin/env bash
# iinit with the native scheme and the real password (RODS_NATIVE_PASSWORDS).
# usage: test_native_password.sh on|off
#   on:  the server runs with RODS_NATIVE_PASSWORDS=1; a password set by iadmin moduser
#        logs in natively, a wrong one does not.
#   off: native login with the real password is refused.
# Needs ~/.irods/irods_environment.json from start-stack.sh and the admin password in
# $ICMD_ADMIN_PASSWORD (default rodspass); the admin session uses pam_password.
set -uo pipefail
MODE=${1:?on|off}; PW=${ICMD_ADMIN_PASSWORD:-rodspass}
U=natuser$$; UPW=Nat-pw-$$
ENV=~/.irods/irods_environment.json
H2=$(mktemp -d); trap 'rm -rf "$H2"' EXIT
mkdir -p "$H2/.irods"
sed -e 's/"irods_authentication_scheme": *"[^"]*"/"irods_authentication_scheme": "native"/' \
    -e "s/\"irods_user_name\": *\"[^\"]*\"/\"irods_user_name\": \"$U\"/" "$ENV" >"$H2/.irods/irods_environment.json"
grep -q "\"$U\"" "$H2/.irods/irods_environment.json" || { echo "FAIL environment for $U"; exit 1; }
FAIL=0
ok()  { echo "PASS $1"; }
bad() { echo "FAIL $1"; echo "$2" | sed 's/^/     | /' | head -20; FAIL=1; }
as_user() { HOME=$H2 timeout 60 "$@" 2>&1 </dev/null; }

rm -f ~/.irods/.irodsA
echo "$PW" | iinit >/dev/null 2>&1 || { echo "FAIL admin iinit"; exit 1; }
iadmin mkuser "$U" rodsuser && iadmin moduser "$U" password "$UPW" || { echo "FAIL create $U"; exit 1; }

out=$(echo "$UPW" | HOME=$H2 timeout 60 iinit 2>&1); rc=$?
if [ "$MODE" = on ]; then
  [ $rc -eq 0 ] && ok "native iinit with the real password" || bad "native iinit with the real password (rc=$rc)" "$out"
  out=$(as_user ils); [ $? -eq 0 ] && ok "ils as native user" || bad "ils as native user" "$out"
  rm -f "$H2/.irods/.irodsA"
  out=$(echo "wrong-$UPW" | HOME=$H2 timeout 60 iinit 2>&1) && bad "native iinit with a wrong password succeeded" "$out" || ok "wrong password refused"
  # A password changed while the setting is on replaces the secret.
  iadmin moduser "$U" password "$UPW-2"
  rm -f "$H2/.irods/.irodsA"
  out=$(echo "$UPW" | HOME=$H2 timeout 60 iinit 2>&1) && bad "old password still works" "$out" || ok "old password refused after change"
  out=$(echo "$UPW-2" | HOME=$H2 timeout 60 iinit 2>&1) && ok "new password works" || bad "new password" "$out"
else
  [ $rc -ne 0 ] && ok "native iinit with the real password refused (setting off)" || bad "native login succeeded with the setting off" "$out"
fi
iadmin rmuser "$U" || true
exit $FAIL
