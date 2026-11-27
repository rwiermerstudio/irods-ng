#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 <target_dir> [rods_cli_bin]" >&2
    exit 1
fi

TARGET_DIR="$1"
if [ "$#" -eq 2 ]; then
    RODS_CLI_BIN="$(realpath "$2")"
else
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
    RELEASE_BIN="$REPO_ROOT/target/release/rods-cli"
    DEBUG_BIN="$REPO_ROOT/target/debug/rods-cli"
    if [ -x "$RELEASE_BIN" ] && [ -x "$DEBUG_BIN" ]; then
        if [ "$DEBUG_BIN" -nt "$RELEASE_BIN" ]; then
            RODS_CLI_BIN="$DEBUG_BIN"
        else
            RODS_CLI_BIN="$RELEASE_BIN"
        fi
    elif [ -x "$RELEASE_BIN" ]; then
        RODS_CLI_BIN="$RELEASE_BIN"
    elif [ -x "$DEBUG_BIN" ]; then
        RODS_CLI_BIN="$DEBUG_BIN"
    else
        echo "error: rods-cli binary not found; pass [rods_cli_bin] or run cargo build first" >&2
        exit 1
    fi
fi

mkdir -p "$TARGET_DIR"

COMMANDS=(
    iinit
    ienv
    iadmin
    imkdir
    ils
    iput
    iget
    irm
    imeta
    iquery
    iquest
    ichmod
    irepl
    itrim
)

for cmd in "${COMMANDS[@]}"; do
    ln -sf "$RODS_CLI_BIN" "$TARGET_DIR/$cmd"
done

echo "Installed ${#COMMANDS[@]} BusyBox symlinks in $TARGET_DIR -> $RODS_CLI_BIN"
