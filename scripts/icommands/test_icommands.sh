#!/usr/bin/env bash
# Stock iCommands against irods-ng. Needs an irods_environment.json (see start-stack.sh)
# in ~/.irods and the admin password in $ICMD_ADMIN_PASSWORD (default rodspass).
# Every check runs; the script exits non-zero if any failed.
set -uo pipefail
PW=${ICMD_ADMIN_PASSWORD:-rodspass}
H=/tempZone/home/rods; T=$H/icmd-test-$$
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
FAIL=0; PASS=0
# Strip the 5.x major-version warning, which irods-ng's 4.3.3 version string triggers.
filter() { grep -v -e 'Major version number mismatch' -e '^ *iCommands *:' -e '^ *iRODS server:' -e '^\s*$' || true; }
ok()   { echo "PASS $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL $1"; FAIL=$((FAIL+1)); echo "$2" | sed 's/^/     | /' | head -20; }
# check <name> <expected-regex-or-empty> <cmd...>: command must exit 0 and (optionally) print a match.
check() {
  local name=$1 want=$2; shift 2
  local out rc; out=$(timeout 120 "$@" 2>&1 </dev/null); rc=$?; out=$(printf '%s\n' "$out" | filter)
  if [ $rc -ne 0 ]; then bad "$name (rc=$rc)" "$out"; return; fi
  if [ -n "$want" ] && ! printf '%s\n' "$out" | grep -Eq -- "$want"; then bad "$name (no match for /$want/)" "$out"; return; fi
  ok "$name"
}
# check_fails <name> <cmd...>: command must exit non-zero.
check_fails() {
  local name=$1; shift
  local out rc; out=$(timeout 120 "$@" 2>&1 </dev/null); rc=$?
  if [ $rc -eq 0 ]; then bad "$name (expected failure)" "$(printf '%s\n' "$out" | filter)"; else ok "$name"; fi
}

echo "iCommands $(ienv 2>/dev/null | sed -n 's/.*irods_version - //p')"

rm -f ~/.irods/.irodsA
check "iinit (pam_password)" "" bash -c "echo '$PW' | iinit"
check "ils (home)" "^$H:" ils
check "imkdir -p" "" imkdir -p "$T/a/b"
check "ils -l collection" "C- $T/a" ils -l "$T"
check "ils -r" "$T/a/b" ils -r "$T"
check "iadmin lu" "^rods#tempZone" iadmin lu
check "iadmin lr" "demoResc" iadmin lr
check "iquest GenQuery1" "COLL_NAME = $T/a" iquest "select COLL_NAME where COLL_NAME = '$T/a'"
check "irm -r -f collection" "" irm -r -f "$T"
check_fails "ils removed collection" ils "$T"

echo "passed $PASS, failed $FAIL"
[ $FAIL -eq 0 ]
