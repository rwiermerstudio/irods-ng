# irods-ng (`rods-ng`)

A clean-room Rust implementation of the iRODS process model designed as a drop-in backend for **Yoda** (unmodified `yoda-ruleset`, `yoda-portal`, `python-irodsclient`), **DavRODS**, and **iCommands**.

## Architecture

Instead of forking a process per client connection (`irodsServer` → `irodsAgent`), `rods-ng` separates the control plane, data plane, and rule engine into lightweight async services:

- **[`rods-ctrl`](crates/rods-ctrl)**: Async Tokio control plane & catalog provider speaking both HTTP/JSON (`:8088`) and the native iRODS wire protocol (`:1247`, TLS, `XML_PROT` + `NATIVE_PROT` binary `packStruct`, PAM & native auth, GenQuery1, GenQuery2, ACLs, AVUs, resource hierarchies).
- **[`rods-mover`](crates/rods-mover)**: Stateless HTTP/TLS data-plane storage mover verified by Ed25519 capability tickets.
- **[`rods-genquery2`](crates/rods-genquery2)**: Full GenQuery2 parser, planner, and SQL compiler with automatic joins and ACL enforcement.
- **[`rods-rule-engine`](crates/rods-rule-engine)**: Python rule engine sidecar executing unmodified stock `UtrechtUniversity/yoda-ruleset` (both Python rules and iRODS Rule Language `.re`).
- **[`rods-cli`](crates/rods-cli)**: `rods` CLI with iCommands-compatible symlinks (`ils`, `iput`, `iget`, `imkdir`, `irm`, `imv`, `imeta`, `ichmod`, `iquest`, `iadmin`, `iinit`, `ienv`, `ipwd`, `icd`).
- **[`rods-core`](crates/rods-core)**: Shared domain types, permissions, and Ed25519 capability tickets.

## Quickstart

```bash
# 1. Start PostgreSQL
docker compose up -d postgres

# 2. Build release binaries
cargo build --release --workspace

# 3. Run database migrations & start the Yoda-compatible stack
#    (1 rods-ctrl provider + 1 rods-mover resource + 1 rods-rule-engine)
./scripts/start-rods-ng-yoda.sh
```

## Migration & Testing Scripts

- `scripts/migrate_icat_to_rods_ng.py`: Migrates an existing iRODS ICAT PostgreSQL database to the `rods-ng` schema.
- `scripts/e2e-m2.sh`: End-to-end suite for `rods-cli` / iCommands, GenQuery2, ACLs, AVUs, and resource trees.
- `scripts/test_yoda_portal.py`: Live verification against unmodified `yoda-portal` over strict TLS.
- `scripts/test_davrods.py`: Live WebDAV E2E suite against unmodified official `ghcr.io/utrechtuniversity/davrods`.
- `scripts/benchmark_yoda.py`: Head-to-head latency, throughput, and RSS benchmark vs stock iRODS.
