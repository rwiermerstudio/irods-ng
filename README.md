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
  --access-key-file /etc/irods-ng/secrets/s3_access_key \
  --secret-key-file /etc/irods-ng/secrets/s3_secret_key \
  --s3-storage-class GLACIER \
  --glacier-restore-days 7 \
  --glacier-restore-tier Standard
```

For archived S3 Glacier / Deep Archive / tape-gateway objects, trigger and inspect restores with:

```bash
rods-cli irestore --status /tempZone/home/rods/archive.tar
rods-cli irestore --days 7 --tier Expedited /tempZone/home/rods/archive.tar
```

Any OpenDAL-specific option can also be passed via `--backend-opt KEY=VALUE` or `RODS_BACKEND_OPT_<KEY>=<VALUE>`. Credential-like options (`*secret*`, `*password*`, `*token*`, `*_key`, ...) are refused from the environment; use the `--*-file` flags. The AWS SDK variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`) are not read either.

## Secrets and authentication

**No secret is ever read from an environment variable.** Every secret comes from a file that must be `0600` (or stricter), looked up in this order:

1. an explicit `--<name>-file` flag (or its `RODS_<NAME>_FILE` variable, which holds only the path),
2. `$CREDENTIALS_DIRECTORY/<name>` (systemd `LoadCredential=`),
3. `/run/secrets/<name>` (Docker / Kubernetes secrets).

| Secret (file name) | Used by | Flag |
|---|---|---|
| `database_url` | `rods-ctrl` | `--database-url-file` |
| `ctrl_private_key` | `rods-ctrl` | `--ctrl-private-key-file` |
| `admin_password` | `rods-ctrl migrate` (first bootstrap only) | `--admin-password-file` |
| `internal_secret` | `rods-ctrl`, `rods-rule-engine` (optional; UDS `SO_PEERCRED` needs none) | `--internal-secret-file` |
| `audit_amqp_url` | `rods-ctrl` | `--audit-amqp-url-file` |
| `mover_private_key` | `rods-mover` | `--mover-private-key-file` |
| `backend_access_key`, `backend_secret_key`, `backend_password` | `rods-mover` | `--access-key-file`, `--secret-key-file`, `--password-file` |

If one of the old variables (`DATABASE_URL`, `RODS_CTRL_PRIVATE_KEY`, `RODS_MOVER_PRIVATE_KEY`, `RODS_ADMIN_PASSWORD`, `RODS_INTERNAL_SECRET`, `RODS_AUDIT_AMQP_URL`, `RODS_BACKEND_*_KEY`, `RODS_BACKEND_PASSWORD`, `RODS_PASSWORD`) is still set, the service refuses to start and says which file to use instead. `RODS_ALLOW_ENV_SECRETS`, `RODS_PAM_DEV_PASSWORD` and `RODS_ALLOW_NATIVE_DEV` no longer exist.

```bash
# Keys straight into files (private 0600, public 0644)
rods-ctrl keygen --out-dir /etc/irods-ng/secrets
# First bootstrap: creates zone + admin from the admin_password file
CREDENTIALS_DIRECTORY=/etc/irods-ng/secrets rods-ctrl migrate
# Set or reset any password (stdin or --password-file); revokes the user's PAM temp passwords
CREDENTIALS_DIRECTORY=/etc/irods-ng/secrets rods-ctrl set-password --user rods
```

Passwords are checked only against the Argon2id hashes in the catalog, for both the HTTP API (`/v1/auth/login`) and the iRODS wire protocol:

- **`pam_password` / `pam_interactive`** (what Yoda, the portal and DavRODS use): the password is checked against the hash and the client gets a temporary password, as in iRODS.
- **`native`**: accepts only those PAM temporary passwords (challenge/response verified per connection), so python-irodsclient's PAM-then-native flow and iCommands' cached `.irodsA` keep working. By default native login with a user's real password is not possible, because only hashes are stored: use `pam_password` instead. To allow it (stock `iinit` with `irods_authentication_scheme: native`), start `rods-ctrl` with `RODS_NATIVE_PASSWORDS=1`: every password set from then on is also stored in `principals.native_secret`, encrypted with AES-256-GCM under a key derived from the ctrl private key. Passwords set before the switch keep working only through PAM until they are set again. `rods-ctrl set-password` and `migrate` need the ctrl private key (`RODS_CTRL_PRIVATE_KEY_FILE` or the credentials directory) when the setting is on. Without it, setting a password clears any stored secret and stored secrets are never used. Temporary passwords last `RODS_PAM_PASSWORD_TTL_SECS` (default 14 days), are derived with an HMAC keyed from the ctrl signing key (the catalog holds only a nonce and an expiry), and stop working when the user's password changes.

rods-ctrl reports itself to clients as iRODS 4.3.3. `RODS_IRODS_VERSION` (for example `5.0.1`) changes that. iCommands 5.x print a major-version warning against 4.x, but python-irodsclient chooses protocol features from this version, so test your clients before changing it.
- `rods-cli iinit` takes `--password-file` or prompts; `--password` still works but shows up in `ps`.

## Rules and large transfers

- **Rule timeouts.** `EXEC_MY_RULE` (`irule`), `/v1/rules/exec` and delayed rules wait for the rule to finish: `RODS_RULE_EXEC_TIMEOUT_SECS` (default `0`, no limit, as in iRODS). Policy enforcement points have their own limit, `RODS_PEP_TIMEOUT_SECS` (default 15).
- **Server-side copies** (`DATA_OBJ_COPY`, `msiDataObjCopy`, `icp`/`irsync` between two iRODS paths with `rods-cli`, `POST /v1/objects/copy`) stream from mover to mover in 8 MiB chunks, so object size does not matter and nothing is buffered whole. The destination's size and checksum come from the mover's signed receipt and must match the bytes read from the source, or the copy fails (a new destination is removed, an overwritten one is marked stale).
- **python-irodsclient multi-threaded put/get** (its default above 32 MiB) works: `GET_FILE_DESCRIPTOR_INFO` hands out a replica token, the extra streams open the replica with it and finish with `REPLICA_CLOSE`. Tokens live in the rods-ctrl process, so all connections of one transfer must reach the same instance.
- **Long transfers.** Mover tickets of an open descriptor are re-signed before they expire, so a transfer can stay open as long as it needs. HTTP API transfer tickets last 15 minutes plus one second per MiB of the object.
- Uploads through the wire protocol are hashed by the mover as the bytes arrive, so close only hashes what was written out of order.

`scripts/test_large_transfers.py` checks all of this with python-irodsclient (CI runs it with `--with-rules`).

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
- `scripts/check-layering.sh`: Enforces the `rods-ctrl` module layering rules (SQL only in `catalog/`, tickets only in `mover/`, transport-free `ops/`, Yoda-free core).
- `scripts/e2e-pgbouncer.sh`: Runs `rods-ctrl` migrate, serve and a concurrent CLI/GenQuery2 workload through PgBouncer in transaction pooling mode (CI).
- `scripts/icommands/test_icommands.sh` & `scripts/icommands/test_native_password.sh`: Stock iCommands 5.1.0 compatibility and native-password tests (CI).
- `scripts/test_auth_native.py`: PAM and native wire-protocol authentication checks with python-irodsclient (CI).
- `scripts/test_large_transfers.py`: Multi-threaded transfers, server-side copies over 64 MiB, and long-running rules (CI).
- `scripts/test_p0_regressions.py`: Regression suite for internal RPC access/ACLs, truncate, TLS preamble caps, HTTP move, and special-character renames (CI).
- `scripts/e2e-m2.sh`: End-to-end suite for `rods-cli` / iCommands, GenQuery2, ACLs, AVUs, and resource trees.
- `scripts/test_storage_backends.py`: Live multi-backend E2E suite verifying S3 (SigV4), POSIX, Memory, and cross-backend POSIX → S3 replication.
- `scripts/test_yoda_portal.py`: Live verification against unmodified `yoda-portal` over strict TLS.
- `scripts/test_davrods.py`: Live WebDAV E2E suite against unmodified official `ghcr.io/utrechtuniversity/davrods`.
- `scripts/benchmark_yoda.py`: Head-to-head latency, throughput, and RSS benchmark vs stock iRODS.

## Contributor Documentation

- [PROJECT.md](PROJECT.md): Crate map, `rods-ctrl` layering rules, migrations, security model, and CI test matrix.
- [docs/core-gaps.md](docs/core-gaps.md): Known core gaps outside what Yoda currently exercises.
- [packaging/virtualbox/README.md](packaging/virtualbox/README.md): Building and running the Rocky Linux 9 VirtualBox appliance (Yoda + DavRODS + `irods-ng`).
