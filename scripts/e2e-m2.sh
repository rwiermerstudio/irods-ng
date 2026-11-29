#!/usr/bin/env bash
# Live E2E suite for rods-ng Milestone 2 (F13).
# Spins up an isolated database on the compose PG16 instance, one rods-ctrl and
# two rods-mover instances, exercises ACLs/groups/GenQuery2/hierarchies/irepl/itrim
# across several users, then tears everything down.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$REPO/target/release"
WORK="$(mktemp -d /tmp/rods-e2e.XXXXXX)"
chmod 700 "$WORK"
CTRL_PORT=18080; M1_PORT=18443; M2_PORT=18444
DB=rods_ng_e2e
export RODS_ZONE_NAME=tempZone RODS_ADMIN_USER=rods
PIDS=()
PASS=0; FAIL=0; FAILED=()

cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  docker compose -f "$REPO/docker-compose.yml" exec -T postgres \
    psql -U rods -d rods_ng -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1
  [ "${KEEP_WORK:-0}" = 1 ] || rm -rf "$WORK"
}
trap cleanup EXIT

ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); FAILED+=("$1"); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "$2" | sed 's/^/        | /' | head -8; }
# as <user> <cmd...>  -> runs icommand with a per-user HOME
as() { local u=$1; shift; HOME="$WORK/home-$u" "$WORK/bin/$1" "${@:2}" 2>&1; }
expect_ok()   { local d=$1; shift; local o; if o=$("$@"); then ok "$d"; else bad "$d" "$o"; fi; LAST="$o"; }
expect_fail() { local d=$1 pat=$2; shift 2; local o; if o=$("$@"); then bad "$d (unexpectedly succeeded)" "$o";
  elif [ -n "$pat" ] && ! grep -qE "$pat" <<<"$o"; then bad "$d (wrong error, want /$pat/)" "$o"; else ok "$d"; fi; LAST="$o"; }
expect_grep() { local d=$1 pat=$2; if grep -qE "$pat" <<<"$LAST"; then ok "$d"; else bad "$d (want /$pat/)" "$LAST"; fi; }
expect_nogrep() { local d=$1 pat=$2; if grep -qE "$pat" <<<"$LAST"; then bad "$d (found /$pat/)" "$LAST"; else ok "$d"; fi; }
wait_port() { for _ in $(seq 1 100); do (echo >/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }

echo "== setup ($WORK)"
docker compose -f "$REPO/docker-compose.yml" up -d --wait postgres >/dev/null || { echo "postgres failed"; exit 1; }
docker compose -f "$REPO/docker-compose.yml" exec -T postgres psql -U rods -d rods_ng -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" -c "CREATE DATABASE $DB" >/dev/null
# Secrets live in 0600 files only (never in environment variables).
mkdir -p "$WORK/creds"; chmod 700 "$WORK/creds"
"$BIN/rods-ctrl" keygen --out-dir "$WORK/creds" 2>/dev/null
( umask 0177
  printf '%s\n' "postgres://rods:rods_dev_password@127.0.0.1:5433/$DB" >"$WORK/creds/database_url"
  printf '%s\n' rods >"$WORK/creds/admin_password" )
export CREDENTIALS_DIRECTORY="$WORK/creds"
export RODS_CTRL_PUBLIC_KEY_FILE="$WORK/creds/ctrl_public_key" RODS_MOVER_PUBLIC_KEY_FILE="$WORK/creds/mover_public_key"
"$BIN/rods-ctrl" migrate >"$WORK/migrate.log" 2>&1 || { cat "$WORK/migrate.log"; exit 1; }
RODS_CTRL_BIND=127.0.0.1:$CTRL_PORT "$BIN/rods-ctrl" serve >"$WORK/ctrl.log" 2>&1 & PIDS+=($!)
RODS_MOVER_BIND=127.0.0.1:$M1_PORT RODS_VAULT_ROOT="$WORK/vault1" "$BIN/rods-mover" >"$WORK/m1.log" 2>&1 & PIDS+=($!)
RODS_MOVER_BIND=127.0.0.1:$M2_PORT RODS_VAULT_ROOT="$WORK/vault2" "$BIN/rods-mover" >"$WORK/m2.log" 2>&1 & PIDS+=($!)
for p in $CTRL_PORT $M1_PORT $M2_PORT; do wait_port $p || { echo "port $p not up"; tail "$WORK"/*.log; exit 1; }; done
export RODS_ENDPOINT=http://127.0.0.1:$CTRL_PORT

echo "== F12 symlink helper"
expect_ok "install-symlinks.sh creates 14 links" "$REPO/scripts/install-symlinks.sh" "$WORK/bin" "$BIN/rods-cli"
expect_ok "symlink dispatch (ils -> rods-cli)" test "$(readlink "$WORK/bin/ils")" = "$BIN/rods-cli"

echo "== users / groups"
login() { mkdir -p "$WORK/home-$1"; as "$1" iinit --user "$1" --password "$2"; }
expect_ok "admin iinit" login rods rods
expect_ok "mkresc r1 (posix, mover1)" as rods iadmin mkresc r1 posix http://127.0.0.1:$M1_PORT "$WORK/vault1"
expect_ok "mkresc r2 (posix, mover2)" as rods iadmin mkresc r2 posix http://127.0.0.1:$M2_PORT "$WORK/vault2"
for u in alice bob carol; do expect_ok "mkuser $u" as rods iadmin mkuser $u pw_$u; expect_ok "iinit $u" login $u pw_$u; done
expect_ok "mkgroup lab" as rods iadmin mkgroup lab
expect_ok "atg lab bob" as rods iadmin atg lab bob
expect_fail "non-admin mkuser denied" "403|admin" as alice iadmin mkuser mallory x
expect_fail "non-admin mkresc denied" "403|admin" as alice iadmin mkresc evil posix http://127.0.0.1:1 /tmp

echo "== F07 ACLs"
head -c 3000000 /dev/urandom >"$WORK/a.bin"; SHA_A=$(sha256sum <"$WORK/a.bin" | cut -d' ' -f1)
expect_ok "alice iput -R r1" as alice iput -R r1 "$WORK/a.bin" a.bin
expect_fail "bob ils alice home denied" "403|404" as bob ils /tempZone/home/alice/a.bin
expect_fail "bob iget alice file denied" "403|404" as bob iget /tempZone/home/alice/a.bin "$WORK/bob.bin"
expect_ok "alice ichmod read lab" as alice ichmod read lab a.bin
expect_ok "bob (via lab) iget allowed" as bob iget -f /tempZone/home/alice/a.bin "$WORK/bob.bin"
expect_ok "bob download sha256 matches" test "$(sha256sum <"$WORK/bob.bin" | cut -d' ' -f1)" = "$SHA_A"
expect_fail "carol (not in lab) iget denied" "403|404" as carol iget /tempZone/home/alice/a.bin "$WORK/carol.bin"
expect_fail "bob irm with read only denied" "403" as bob irm /tempZone/home/alice/a.bin
expect_fail "bob imeta add with read only denied" "403" as bob imeta add -d /tempZone/home/alice/a.bin k v
expect_fail "bob ichmod with read only denied" "403" as bob ichmod own bob /tempZone/home/alice/a.bin
expect_ok "ils -A shows lab ACL" as alice ils -A a.bin
expect_grep "ils -A lists lab read_object" "lab#tempZone.*read_object"
expect_ok "rfg lab bob" as rods iadmin rfg lab bob
expect_fail "bob denied after rfg" "403|404" as bob iget -f /tempZone/home/alice/a.bin "$WORK/bob.bin"
expect_ok "admin bypass iget" as rods iget -f /tempZone/home/alice/a.bin "$WORK/admin.bin"
expect_fail "upload oracle: bob iput onto existing alice name -> 403 not 409" "403" as bob iput -R r1 "$WORK/a.bin" /tempZone/home/alice/a.bin

echo "== F07 recursive ichmod privesc"
expect_ok "alice imkdir shared" as alice imkdir shared
expect_ok "alice iput shared/secret" as alice iput -R r1 "$WORK/a.bin" shared/secret.bin
expect_ok "alice ichmod own bob shared (non-recursive)" as alice ichmod own bob shared
expect_fail "bob ichmod -r own carol shared -> 403 (no own on secret)" "403" as bob ichmod -r own carol /tempZone/home/alice/shared
expect_fail "carol still denied on secret" "403|404" as carol iget /tempZone/home/alice/shared/secret.bin "$WORK/c.bin"
expect_ok "alice ichmod -r read carol shared" as alice ichmod -r read carol shared
expect_ok "carol iget secret after recursive grant" as carol iget -f /tempZone/home/alice/shared/secret.bin "$WORK/c.bin"

echo "== F08 metadata + F09 GenQuery2"
expect_ok "alice imeta add" as alice imeta add -d a.bin project apollo
expect_ok "alice ichmod read bob a.bin" as alice ichmod read bob a.bin
expect_ok "alice ichmod read carol a.bin" as alice ichmod read carol a.bin
expect_ok "iquery --sql-only" as bob iquery --sql-only "SELECT DATA_NAME WHERE DATA_NAME = 'a.bin' OR DATA_NAME LIKE '%'"
expect_grep "non-admin SQL uses EXISTS ACL" "EXISTS"
expect_grep "literals are bound params" "\\\$1"
expect_nogrep "no inlined literals" "'a\.bin'"
expect_ok "bob iquery OR-injection attempt" as bob iquery "SELECT DATA_NAME, COLL_NAME WHERE DATA_NAME = 'zzz' OR DATA_NAME LIKE '%'"
expect_grep "bob sees a.bin (granted)" "a\.bin"
expect_nogrep "bob does NOT see secret.bin" "secret\.bin"
expect_ok "carol iquery" as carol iquery "SELECT DATA_NAME WHERE DATA_NAME LIKE '%'"
expect_grep "carol sees secret.bin (recursive grant)" "secret\.bin"
expect_ok "alice COUNT with 3 ACL rows on a.bin" as alice iquery "SELECT COUNT(DATA_ID) WHERE DATA_NAME = 'a.bin'"
expect_grep "COUNT not inflated by ACL joins (=1)" "^1$"
expect_ok "alice SUM(DATA_SIZE)" as alice iquery "SELECT SUM(DATA_SIZE) WHERE DATA_NAME = 'a.bin'"
expect_grep "SUM = 3000000 (no duplicate rows)" "^3000000(\.0+)?$"
expect_ok "metadata query" as bob iquery "SELECT DATA_NAME, META_DATA_ATTR_VALUE WHERE META_DATA_ATTR_NAME = 'project'"
expect_grep "AVU join returns apollo" "apollo"
expect_fail "malformed query rejected" "400|error|parse" as bob iquery "SELECT FROM WHERE"
expect_fail "unknown column rejected" "400|unknown|column" as bob iquery "SELECT NOPE_COLUMN"
expect_fail "raw SQL injection rejected" "400|parse|error" as bob iquery "SELECT DATA_NAME WHERE DATA_NAME = 'x'; DROP TABLE acls; --'"

echo "== F10 resource hierarchies"
expect_ok "mkresc repl (replication)" as rods iadmin mkresc repl replication
expect_ok "addchildtoresc repl r1" as rods iadmin addchildtoresc repl r1
expect_ok "addchildtoresc repl r2" as rods iadmin addchildtoresc repl r2
expect_fail "posix leaf cannot have children" "" as rods iadmin addchildtoresc r1 repl
expect_ok "mkresc repl2" as rods iadmin mkresc repl2 replication
expect_ok "addchildtoresc repl repl2" as rods iadmin addchildtoresc repl repl2
expect_fail "cycle repl2 -> repl rejected" "" as rods iadmin addchildtoresc repl2 repl
expect_ok "rmchildfromresc repl repl2" as rods iadmin rmchildfromresc repl repl2
expect_fail "non-admin addchildtoresc denied" "403|admin" as alice iadmin addchildtoresc repl repl2
head -c 5000000 /dev/urandom >"$WORK/b.bin"; SHA_B=$(sha256sum <"$WORK/b.bin" | cut -d' ' -f1)
expect_ok "alice iput -R repl b.bin" as alice iput -R repl "$WORK/b.bin" b.bin
expect_ok "ils -l b.bin" as alice ils -l
expect_grep "replica on r1" " r1 .*b\.bin"
expect_grep "replica on r2" " r2 .*b\.bin"
expect_ok "physical files in both vaults" bash -c "[ \$(grep -rl . '$WORK/vault1' 2>/dev/null | xargs -r sha256sum | grep -c $SHA_B) -ge 1 ] && [ \$(grep -rl . '$WORK/vault2' 2>/dev/null | xargs -r sha256sum | grep -c $SHA_B) -ge 1 ]"

echo "== F11 irepl / itrim"
expect_fail "bob itrim without delete perm denied" "403|404" as bob itrim -N 1 /tempZone/home/alice/b.bin
expect_ok "itrim -N 1 -S r1" as alice itrim -N 1 -S r1 b.bin
expect_grep "remaining 1" "remaining good replicas: 1"
expect_ok "ils -l after trim" as alice ils -l
expect_nogrep "no r1 replica of b.bin" " r1 .*b\.bin"
LAST=$(as alice itrim -N 1 b.bin); if grep -qE "remaining good replicas: 1|409|min" <<<"$LAST"; then ok "itrim never drops below 1 copy"; else bad "itrim min_copies" "$LAST"; fi
expect_ok "irepl -R r1 b.bin" as alice irepl -R r1 b.bin
expect_grep "irepl reports matching sha256" "$SHA_B"
expect_fail "irepl onto resource already holding good replica" "409" as alice irepl -R r1 b.bin
expect_ok "iget -R r1 after irepl" as alice iget -f -R r1 b.bin "$WORK/b1.bin"
expect_ok "r1 replica sha256 matches" test "$(sha256sum <"$WORK/b1.bin" | cut -d' ' -f1)" = "$SHA_B"
# concurrent trims must not breach min_copies
as alice itrim -N 1 b.bin >"$WORK/t1" 2>&1 & T1=$!; as alice itrim -N 1 b.bin >"$WORK/t2" 2>&1 & T2=$!; wait "$T1" "$T2" 2>/dev/null || true
expect_ok "ils -l after concurrent trims" as alice ils -l
N=$(grep -cE " r[12] .*b\.bin" <<<"$LAST"); [ "$N" -ge 1 ] && ok "concurrent itrim kept >=1 replica ($N)" || bad "concurrent itrim emptied object" "$LAST"
expect_ok "final iget sha256" as alice iget -f b.bin "$WORK/b2.bin"
expect_ok "final sha256 matches" test "$(sha256sum <"$WORK/b2.bin" | cut -d' ' -f1)" = "$SHA_B"

echo "== irm"
expect_ok "alice irm a.bin" as alice irm a.bin
expect_fail "a.bin gone" "404" as alice iget a.bin "$WORK/gone.bin"

echo
echo "== RESULT: $PASS passed, $FAIL failed"
for f in "${FAILED[@]}"; do echo "   - $f"; done
[ "$FAIL" -eq 0 ]
