#!/usr/bin/env bash
# Layering rules of the rods-ctrl service layer (docs: service-layer design, section 2).
#
#   1. Only catalog/ contains SQL.
#   2. Only the mover client builds capability tickets or sets x-rods-ticket.
#   3. ops/ never sees axum, the wire stream, XML or native buffers.
#   4. catalog/ functions take a connection, never a pool.
#
# Rules 1 and 2 are being introduced step by step: the files that still break them are
# listed below. A listed file that no longer breaks its rule also fails the check, so
# each migration PR has to shrink the list. Run from the repository root.
set -euo pipefail

SRC=crates/rods-ctrl/src
cd "$(dirname "$0")/.."

# Files outside catalog/ that still contain SQL.
SQL_ALLOWED=(
  acl.rs
  auth.rs
  delay.rs
  genquery1.rs
  internal_api.rs
  irods/coll.rs
  irods/data_obj.rs
  irods/fd_info.rs
  irods/misc.rs
  irods/query.rs
  irods/replica.rs
  irods/specific_query.rs
  irods/ticket.rs
  irods/transfer.rs
  irods/trash.rs
  main.rs
  mover_io.rs
  native_pw.rs
  pam_temp.rs
  pep.rs
  query.rs
  quota.rs
  repl.rs
  resc.rs
  tickets.rs
)

# Files outside the mover client (mover_io.rs today, mover/ later) that still sign
# capability tickets or set x-rods-ticket.
MOVER_ALLOWED=(
  internal_api.rs
  irods/data_obj.rs
  irods/fd_io.rs
  irods/trash.rs
  main.rs
  repl.rs
)

SQL_RE='sqlx::query|query_as|query_scalar|\bsqlx::raw_sql'
MOVER_RE='x-rods-ticket|CapabilityTicket \{'
OPS_RE='\baxum\b|IrodsStream|quick_xml|NativeBuf|irods_wire|irods_native'

fail=0
err() { echo "layering: $*" >&2; fail=1; }

in_list() {
  local needle=$1; shift
  local x
  for x in "$@"; do [[ $x == "$needle" ]] && return 0; done
  return 1
}

# Every .rs file under src/, relative to src/.
mapfile -t FILES < <(cd "$SRC" && find . -name '*.rs' | sed 's|^\./||' | sort)

for f in "${FILES[@]}"; do
  path="$SRC/$f"
  # Test-only modules set up fixtures with SQL of their own.
  case $f in
    db_tests.rs | */tests.rs) continue ;;
  esac
  case $f in
    catalog/*) sql_ok=1 ;;
    *) sql_ok=0 ;;
  esac
  case $f in
    mover_io.rs | mover/*) mover_ok=1 ;;
    *) mover_ok=0 ;;
  esac

  if [[ $sql_ok == 0 ]] && grep -Eq "$SQL_RE" "$path"; then
    in_list "$f" "${SQL_ALLOWED[@]}" || err "$f contains SQL; move it to catalog/ (rule 1)"
  fi
  if [[ $mover_ok == 0 ]] && grep -Eq "$MOVER_RE" "$path"; then
    in_list "$f" "${MOVER_ALLOWED[@]}" || err "$f signs mover tickets; go through the mover client (rule 2)"
  fi
  case $f in
    ops/*)
      if grep -Eq "$OPS_RE" "$path"; then
        err "$f uses a front-end type; ops/ must stay transport-free (rule 3)"
      fi
      ;;
    catalog/*)
      if grep -Eq '\bPgPool\b|&Pool<' "$path"; then
        err "$f takes a pool; catalog/ functions take &mut PgConnection (rule 4)"
      fi
      ;;
  esac
done

# Stale allow-list entries: the file is gone or clean, so the entry must go.
for f in "${SQL_ALLOWED[@]}"; do
  if [[ ! -f $SRC/$f ]] || ! grep -Eq "$SQL_RE" "$SRC/$f"; then
    err "$f no longer contains SQL; remove it from SQL_ALLOWED"
  fi
done
for f in "${MOVER_ALLOWED[@]}"; do
  if [[ ! -f $SRC/$f ]] || ! grep -Eq "$MOVER_RE" "$SRC/$f"; then
    err "$f no longer signs mover tickets; remove it from MOVER_ALLOWED"
  fi
done

if [[ $fail == 0 ]]; then
  echo "layering: ok (${#SQL_ALLOWED[@]} files still hold SQL, ${#MOVER_ALLOWED[@]} still sign mover tickets)"
fi
exit $fail
