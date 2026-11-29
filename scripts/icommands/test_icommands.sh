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
# Without client-server negotiation the client switches TLS on just for the PAM password
# (SSL_START/SSL_END) and continues in plain text.
NH=$WORK/noneg; mkdir -p "$NH/.irods"
sed -e '/irods_client_server_negotiation/d' -e 's/"irods_client_server_policy": *"[^"]*",//' \
  ~/.irods/irods_environment.json >"$NH/.irods/irods_environment.json"
check "iinit without negotiation (SSL_START/SSL_END)" "" bash -c "echo '$PW' | HOME='$NH' iinit"
check "ils without negotiation" "^$H:" env HOME="$NH" ils
check "imkdir -p" "" imkdir -p "$T/a/b"
check "ils -l collection" "C- $T/a" ils -l "$T"
check "ils -r" "$T/a/b" ils -r "$T"
check "iadmin lu" "^rods#tempZone" iadmin lu
check "iadmin lr" "demoResc" iadmin lr
check "iquest GenQuery1" "COLL_NAME = $T/a" iquest "select COLL_NAME where COLL_NAME = '$T/a'"
check "imeta add -C" "" imeta add -C "$T/a" ck cv cu
check "imeta ls -C" "value: cv" imeta ls -C "$T/a"
check "imeta add -u" "" imeta add -u rods icmd_uk_$$ uv
check "imeta ls -u" "icmd_uk_$$" imeta ls -u rods
check "imeta rm -u" "" imeta rm -u rods icmd_uk_$$ uv
check "imeta rm -C" "" imeta rm -C "$T/a" ck cv cu
check "ichmod inherit" "" ichmod inherit "$T/a"
check "ils -A inheritance" "Inheritance - Enabled" ils -A "$T/a"
check "ichmod read public" "" ichmod read public "$T/a"
check "irule inline" "^hello$" irule 'writeLine("stdout","hello")' null ruleExecOut
printf 'main { writeLine("stdout", "x=*x"); }\nINPUT *x="abc"\nOUTPUT ruleExecOut\n' >"$WORK/t.r"
check "irule -F with INPUT override" "^x=zz$" irule -F "$WORK/t.r" '*x="zz"'
# Data transfer: in-message (< 32 MiB) and streamed (> 32 MiB) put/get, recursive, irsync.
head -c 1000 /dev/urandom >"$WORK/small.bin"
head -c 5M /dev/urandom >"$WORK/med.bin"
head -c 40M /dev/urandom >"$WORK/big.bin"
mkdir -p "$WORK/tree/sub"; echo a >"$WORK/tree/a.txt"; echo b >"$WORK/tree/sub/b.txt"
check "iput small" "" iput "$WORK/small.bin" "$T/small.bin"
check "iput medium -K" "" iput -K "$WORK/med.bin" "$T/med.bin"
check "iput 40 MB -N 4" "" iput -N 4 "$WORK/big.bin" "$T/big.bin"
check_fails "iput existing without -f" iput "$WORK/small.bin" "$T/small.bin"
check "iput -f" "" iput -f "$WORK/small.bin" "$T/small.bin"
check "iput -r" "" iput -r "$WORK/tree" "$T/tree"
check "ils -l sizes" "41943040 .* big.bin" ils -l "$T"
check "ils -L checksum" "sha2:" ils -L "$T/med.bin"
for n in small med big; do
  check "iget $n" "" iget -f "$T/$n.bin" "$WORK/$n.out"
  check "iget $n content" "" cmp "$WORK/$n.bin" "$WORK/$n.out"
done
check "iget -K" "" iget -f -K "$T/med.bin" "$WORK/med.k"
check "iget -r" "" iget -r -f "$T/tree" "$WORK/tree.out"
check "iget -r content" "" diff -r "$WORK/tree" "$WORK/tree.out"
check "irsync dir to coll" "" irsync -r "$WORK/tree" "i:$T/tree_rs"
check "irsync coll to file" "" irsync "i:$T/med.bin" "$WORK/med.rs"
check "irsync content" "" cmp "$WORK/med.bin" "$WORK/med.rs"
check "ichksum" "sha2:" ichksum "$T/small.bin"
check "ichksum -K" "" ichksum -K "$T/big.bin"
check "imeta add -d" "" imeta add -d "$T/small.bin" k1 v1 u1
check "imeta ls -d" "value: v1" imeta ls -d "$T/small.bin"
# Empty GenQuery results: 5.x crashed when the reply had no GenQueryOut.
check "imeta ls -d (no AVUs)" "^None" imeta ls -d "$T/med.bin"
check "imeta ls -R (no AVUs)" "^None" imeta ls -R resc2
check "iqstat (no rules)" "No delayed rules" iqstat
check "ils -A owner ACL" "rods#tempZone:own" ils -A "$T/med.bin"
check "iquest --sql ls" "ShowCollAcls" iquest --sql ls
check "iquest --sql ShowCollAcls" "^own$" iquest --sql ShowCollAcls "$T/a"
check_fails "iquest --sql unknown alias" iquest --sql "no_such_alias_$$"
# Replicas: irepl, itrim, iphymv (resc2 has its own mover).
check "irepl -R resc2" "" irepl -R resc2 "$T/med.bin"
check "ils -l two replicas" "1 resc2 .* med.bin" ils -l "$T/med.bin"
check "irepl again (no-op)" "" irepl -R resc2 "$T/med.bin"
check "itrim -N 1 -S demoResc" "(objects|files) trimmed = 1" itrim -N 1 -S demoResc "$T/med.bin"
check "iget from resc2" "" iget -f "$T/med.bin" "$WORK/med.r2"
check "iget from resc2 content" "" cmp "$WORK/med.bin" "$WORK/med.r2"
check "iphymv -R demoResc" "" iphymv -R demoResc "$T/med.bin"
check "ils -l after iphymv" "demoResc .* med.bin" ils -l "$T/med.bin"
check_fails "no replica left on resc2" bash -c "ils -l '$T/med.bin' | grep -q resc2"
check "ichmod read" "" ichmod read public "$T/small.bin"
check "icp" "" icp "$T/small.bin" "$T/small_cp.bin"
check "imv" "" imv "$T/small_cp.bin" "$T/a/small_mv.bin"
check "irm -f object" "" irm -f "$T/a/small_mv.bin"
check "irm to trash" "" irm "$T/med.bin"
check "trash has it" "med.bin" ils -r /tempZone/trash/home/rods
check_fails "irm collection without -r" irm "$T/tree"
check "irm -r collection to trash" "" irm -r "$T/tree"
check "irmtrash" "" irmtrash
check_fails "trash emptied" bash -c "ils -r /tempZone/trash/home/rods | grep -q med.bin"
# Newer APIs: istream, itouch, isysmeta mod, iquery (GenQuery2), ips, iquota, iuserinfo, izonereport.
check "istream write" "" bash -c "echo streamed | istream write '$T/st.txt'"
check "istream read" "^streamed$" istream read "$T/st.txt"
check "itouch -s" "" itouch -s 1000000000 "$T/st.txt"
check "ils -l after itouch" "2001-09-09" ils -l "$T/st.txt"
check "itouch creates" "" itouch "$T/touched.txt"
check "ils touched object" " 0 demoResc .* touched.txt" ils -l "$T/touched.txt"
check "itouch -c does not create" "" itouch -c "$T/not-created.txt"
check_fails "ils not created" ils "$T/not-created.txt"
check "isysmeta mod datatype" "" isysmeta mod "$T/st.txt" datatype "text"
check "isysmeta mod comment" "" isysmeta mod "$T/st.txt" comment "a-comment"
check "isysmeta ls" "data_type_name: text" isysmeta ls -l "$T/st.txt"
check "isysmeta ls comment" "a-comment" isysmeta ls -l "$T/st.txt"
check "iquery" '\[\["[^"]+","st.txt"\]\]' iquery "select COLL_NAME, DATA_NAME where DATA_NAME = 'st.txt' and COLL_NAME = '$T'"
check "ips" "" ips
check "iquota" "Resource quotas for user" iquota
check "iuserinfo" "type: rodsadmin" iuserinfo
check "izonereport" "demoResc" izonereport
U=icmd_u_$$
check "iadmin mkuser" "" iadmin mkuser "$U" rodsuser
check "iadmin moduser password" "" iadmin moduser "$U" password "pw-$U"
check "iadmin lu user" "user_name: $U" iadmin lu "$U"
# Tickets: another user reads with iget -t until the uses limit is reached.
UH=$WORK/uhome; mkdir -p "$UH/.irods"
sed -e "s/\"irods_user_name\": *\"[^\"]*\"/\"irods_user_name\": \"$U\"/" ~/.irods/irods_environment.json >"$UH/.irods/irods_environment.json"
check "iinit as second user" "" bash -c "echo 'pw-$U' | HOME='$UH' iinit"
check "iput ticket target" "" iput -f "$WORK/small.bin" "$T/tk.bin"
check "iticket create" "" iticket create read "$T/tk.bin" "TK$$"
check "iticket mod uses" "" iticket mod "TK$$" uses 1
check "iticket mod expire" "" iticket mod "TK$$" expire 2099-01-01.00:00:00
check "iticket ls" "uses limit: 1" iticket ls "TK$$"
check_fails "iget without ticket" env HOME="$UH" iget -f "$T/tk.bin" "$WORK/tk.out"
check "iget -t" "" env HOME="$UH" iget -f -t "TK$$" "$T/tk.bin" "$WORK/tk.out"
check "iget -t content" "" cmp "$WORK/small.bin" "$WORK/tk.out"
check_fails "iget -t after uses limit" env HOME="$UH" iget -f -t "TK$$" "$T/tk.bin" "$WORK/tk.out"
check "iticket create on collection" "^ticket:" iticket create read "$T"
check "iticket delete" "" iticket delete "TK$$"
check_fails "deleted ticket" bash -c "iticket ls 'TK$$' | grep -q TK$$"
check "iadmin rmuser" "" iadmin rmuser "$U"
check_fails "iadmin rmuser unknown" iadmin rmuser "$U"
check_fails "iadmin unsupported op is an error" iadmin mkzone "z$$" remote

check "irm -r -f collection" "" irm -r -f "$T"
check_fails "ils removed collection" ils "$T"

echo "passed $PASS, failed $FAIL"
[ $FAIL -eq 0 ]
