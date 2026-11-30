#!/usr/bin/env bash
# Layering rules of the rods-ctrl service layer (docs: service-layer design, section 2).
#
#   1. Only catalog/ contains SQL.
#   2. Only the mover client (mover/) builds capability tickets or sets x-rods-ticket.
#   3. ops/ never sees axum, the wire stream, XML or native buffers.
#   4. catalog/ functions take a connection, never a pool.
#   5. ops/ and catalog/ know nothing of Yoda (policy goes behind PepHandler / AvuObserver).
#
# Run from the repository root.
set -euo pipefail

SRC=crates/rods-ctrl/src
cd "$(dirname "$0")/.."

SQL_RE='sqlx::query|query_as|query_scalar|\bsqlx::raw_sql'
MOVER_RE='x-rods-ticket|CapabilityTicket \{'
OPS_RE='\baxum\b|IrodsStream|quick_xml|NativeBuf|irods_wire|irods_native'

fail=0
err() { echo "layering: $*" >&2; fail=1; }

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
    mover/*) mover_ok=1 ;;
    *) mover_ok=0 ;;
  esac

  if [[ $sql_ok == 0 ]] && grep -Eq "$SQL_RE" "$path"; then
    err "$f contains SQL; move it to catalog/ (rule 1)"
  fi
  if [[ $mover_ok == 0 ]] && grep -Eq "$MOVER_RE" "$path"; then
    err "$f signs mover tickets; go through the mover client (rule 2)"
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
  case $f in
    ops/tests.rs) ;;
    ops/*|catalog/*)
      if grep -Eq 'crate::yoda|org_lock|YodaLockCache' "$path"; then
        err "$f knows about Yoda; policy goes behind PepHandler / AvuObserver (rule 5)"
      fi
      ;;
  esac
done

# Stale allow-list entries: the file is gone or clean, so the entry must go.
if [[ $fail == 0 ]]; then
  echo "layering: ok"
fi
exit $fail
