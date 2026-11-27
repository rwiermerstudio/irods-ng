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

## Migration & Testing Scripts

- `scripts/migrate_icat_to_rods_ng.py`: Migrates an existing iRODS ICAT PostgreSQL database to the `rods-ng` schema.
- `scripts/e2e-m2.sh`: End-to-end suite for `rods-cli` / iCommands, GenQuery2, ACLs, AVUs, and resource trees.
- `scripts/test_storage_backends.py`: Live multi-backend E2E suite verifying S3 (SigV4), POSIX, Memory, and cross-backend POSIX → S3 replication.
- `scripts/test_yoda_portal.py`: Live verification against unmodified `yoda-portal` over strict TLS.
- `scripts/test_davrods.py`: Live WebDAV E2E suite against unmodified official `ghcr.io/utrechtuniversity/davrods`.
- `scripts/benchmark_yoda.py`: Head-to-head latency, throughput, and RSS benchmark vs stock iRODS.
