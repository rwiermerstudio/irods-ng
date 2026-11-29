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

## Storage Backends (`rods-mover`)

`rods-mover` supports both native zero-copy POSIX storage and 14 cloud/remote filesystem backends via Apache OpenDAL (all pure Rust + rustls, zero C FFI):

| Backend (`--backend`) | Target Systems |
|---|---|
| `posix` / `unixfilesystem` | Local ext4/XFS/ZFS, NFS, GPFS/Spectrum Scale, Lustre, CephFS, BeeGFS (direct `pwrite`/`pread`) |
| `s3` | Amazon S3, MinIO, Ceph RGW, Cloudflare R2, Wasabi, DigitalOcean Spaces, Backblaze B2 S3 |
| `gcs` | Google Cloud Storage |
| `azblob` / `azdls` / `azfile` | Azure Blob Storage, Azure Data Lake Storage Gen2, Azure Files |
| `swift` | OpenStack Swift |
| `sftp` | SSH / SFTP remote filesystems & HPC clusters |
| `webdav` | WebDAV, Nextcloud, ownCloud, dCache, remote DavRODS |
| `ftp` | FTP / FTPS |
| `webhdfs` | Hadoop HDFS via WebHDFS REST |
| `oss` | Alibaba Cloud OSS |
| `b2` | Backblaze B2 native |
| `fs` / `memory` | OpenDAL FS / in-memory ephemeral scratch |

Example — start an S3-backed mover alongside a POSIX mover:

```bash
rods-mover \
  --bind 0.0.0.0:8444 \
  --backend s3 \
  --bucket rods-vault \
  --endpoint https://s3.example.org \
  --region us-east-1 \
  --access-key "$S3_ACCESS_KEY" \
  --secret-key "$S3_SECRET_KEY" \
  --s3-storage-class GLACIER \
  --glacier-restore-days 7 \
  --glacier-restore-tier Standard
```

For archived S3 Glacier / Deep Archive / tape-gateway objects, trigger and inspect restores with:

```bash
rods-cli irestore --status /tempZone/home/rods/archive.tar
rods-cli irestore --days 7 --tier Expedited /tempZone/home/rods/archive.tar
```

Any OpenDAL-specific option can also be passed via `--backend-opt KEY=VALUE` or `RODS_BACKEND_OPT_<KEY>=<VALUE>`.

## Running behind PgBouncer

`rods-ctrl serve` can connect to PostgreSQL through PgBouncer in `transaction` pooling mode:

```bash
RODS_DB_PGBOUNCER=1 rods-ctrl serve      # or: rods-ctrl serve --db-pgbouncer
```

Requirements and notes:

- **PgBouncer 1.21 or newer with `max_prepared_statements` set above 0** (for example `max_prepared_statements = 200`). sqlx uses named protocol-level prepared statements. Without PgBouncer's prepared statement tracking you get `prepared statement "sqlx_s_N" does not exist` or `... already exists`. Turning prepared statements off on the client side does not help, because sqlx's unnamed statements are sent across two protocol syncs, which PgBouncer can route to different server connections.
- `RODS_DB_PGBOUNCER=1` stops sending the `extra_float_digits` startup parameter, which PgBouncer rejects. Alternatively, add it to PgBouncer's `ignore_startup_parameters`.
- Run `rods-ctrl migrate` directly against PostgreSQL, not through PgBouncer, because migrations take a session-level advisory lock. `--auto-migrate` is refused in PgBouncer mode.
- Give PgBouncer a `default_pool_size` at least as large as `RODS_DB_MAX_CONNS` for each `rods-ctrl` instance. Some handlers run a pool query while holding a transaction, so a smaller server pool can deadlock under load.

`scripts/e2e-pgbouncer.sh` runs the stack through PgBouncer in transaction mode with a concurrent workload, and CI runs it on every push. Run it with `PGB_MAX_PREPARED=0` to reproduce the failure.

## Yoda integration test

`scripts/yoda-e2e/run.sh` runs unmodified Yoda on irods-ng and drives the important
Yoda workflows through the stock portal:

```bash
cargo build --release --workspace
PG_PASSWORD=... ./scripts/yoda-e2e/run.sh            # needs PostgreSQL with CREATEDB rights
YODA_API_SUITE=1 ./scripts/yoda-e2e/run.sh           # also run Yoda's own pytest-bdd API suite
KEEP_RUNNING=1 ./scripts/yoda-e2e/run.sh             # leave portal (https://localhost:8443) up afterwards
```

It clones stock `yoda-ruleset`, `yoda-portal` and the `yoda` Ansible repository (for test
users, groups and data), starts rods-ctrl (native protocol on :1247 with TLS), rods-mover,
the rule engine and the portal (gunicorn, HTTPS), and provisions Yoda the way Yoda's
Ansible `yoda_rulesets` and `yoda_test` roles do, over the native protocol
(`provision.py`). `test_yoda_workflows.py` then checks PAM login, group management,
browsing and search, folder/file operations, upload/download, the metadata form,
folder locking, submit/reject/accept, securing into the vault (with Yoda's
`copy-to-vault.r` cron job) and data package actions. The report lands in
`target/yoda-e2e/report.md`; provisioning steps that only worked through a fallback are
listed there as issues. CI runs it as the `integration-yoda` job.

## Migration & Testing Scripts

- `scripts/migrate_icat_to_rods_ng.py`: Migrates an existing iRODS ICAT PostgreSQL database to the `rods-ng` schema.
- `scripts/e2e-pgbouncer.sh`: Runs `rods-ctrl` migrate, serve and a concurrent CLI/GenQuery2 workload through PgBouncer in transaction pooling mode.
- `scripts/e2e-m2.sh`: End-to-end suite for `rods-cli` / iCommands, GenQuery2, ACLs, AVUs, and resource trees.
- `scripts/test_storage_backends.py`: Live multi-backend E2E suite verifying S3 (SigV4), POSIX, Memory, and cross-backend POSIX → S3 replication.
- `scripts/test_yoda_portal.py`: Live verification against unmodified `yoda-portal` over strict TLS.
- `scripts/test_davrods.py`: Live WebDAV E2E suite against unmodified official `ghcr.io/utrechtuniversity/davrods`.
- `scripts/benchmark_yoda.py`: Head-to-head latency, throughput, and RSS benchmark vs stock iRODS.
