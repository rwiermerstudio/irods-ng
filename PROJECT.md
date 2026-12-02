# Project: irods-ng (`rods-ng`)

A clean-room Rust reimplementation of the iRODS server, built as a drop-in backend for
Yoda (unmodified `yoda-ruleset`, `yoda-portal`, python-irodsclient), DavRODS and iCommands.
User-facing docs live in [README.md](README.md); this file is the map for contributors.

## Architecture

| Component | Role |
|---|---|
| `crates/rods-ctrl` | Async control plane and catalog provider. HTTP/JSON API plus the iRODS wire protocol (port 1247, TLS, `XML_PROT` and `NATIVE_PROT`), GenQuery1/2, ACLs, AVUs, resource hierarchies, tickets, quotas, delay server, PEP dispatch, auditing. PostgreSQL 16 via `sqlx`; works through PgBouncer transaction pooling. |
| `crates/rods-mover` | Stateless data mover built around the `StorageBackend` trait (`storage/posix.rs` for direct POSIX I/O, `storage/dal.rs` for 14 OpenDAL backends: S3/Glacier, GCS, Azure, Swift, SFTP, WebDAV, ...) with typed `StorageError` mapping. Every request carries an Ed25519 capability ticket signed by rods-ctrl. |
| `crates/rods-rule-engine` | Python sidecar running the stock Yoda ruleset (Python rules and iRODS Rule Language). Talks to rods-ctrl over a Unix socket authenticated by `SO_PEERCRED`. Unit tests in `tests/` (`python -m unittest discover -s crates/rods-rule-engine/tests -t crates/rods-rule-engine`, 123 tests, needs `requests`); a broad `except` needs a `noqa: BLE001` reason (`ruff` in CI). |
| `crates/rods-genquery2` | GenQuery2 lexer, parser, column catalog and SQL compiler with ACL guardrails. No DB dependency. |
| `crates/rods-core` | Shared DTOs, 10-level permission model, Ed25519 tickets and session tokens, audit types, the file-only secret loader. |
| `crates/rods-cli` | BusyBox-style `rods-cli` with iCommands-named symlinks (`ils`, `iput`, `iadmin`, ...) over the HTTP API: one module per command under `src/commands/`, `clap` for flags, and a typed `ApiClient` (`src/api.rs`). |
| `migrations/` | Embedded `sqlx` migrations, applied by `rods-ctrl migrate` (or `serve --auto-migrate`). |

### rods-ctrl layering & modules

`rods-ctrl` is organized into strict layers enforced in CI by [`scripts/check-layering.sh`](scripts/check-layering.sh):
1. Only `catalog/` contains SQL.
2. Only `mover/` builds capability tickets or sets `x-rods-ticket`.
3. `ops/` is transport-free (no `axum`, wire streams, XML, or `NativeBuf`).
4. `catalog/` functions take `&mut PgConnection`, never a `PgPool` (callers own transactions).
5. `ops/` and `catalog/` know nothing of Yoda (policy lives behind `PepHandler` / `AvuObserver`).

Module map:

- `main.rs`, `config.rs`, `state.rs`, `ctx.rs`, `error.rs`, `path.rs`, `best_effort.rs`: CLI (`keygen`, `migrate`, `set-password`, `serve`), `AppState`, `OpCtx`, `OpError`, and shared helpers.
- `catalog/`: the only SQL layer (`acls`, `avus`, `collections`, `dynamic`, `listing`, `objects`, `principals`, `quotas`, `replicas`, `resolve`, `resources`, `rules`, `stat`, `temp_passwords`, `tickets`, plus `outbox` / `prune_outbox` / `ping` in `mod.rs` and `tests.rs`).
- `ops/`: transport-free service layer — one implementation per operation (`acl`, `checksum`, `collection`, `copy`, `metadata`, `read`, `rename`, `replica`, `resource`, `stat`, `truncate`, `unlink`, `user`, `write`, plus `tests.rs`). Every front end (HTTP, wire, internal RPC) decodes, calls `ops/`, and encodes, with identical semantics and PEP firing.
- `http/`: Axum HTTP/JSON front end (`mod.rs`, `avus`, `collections`, `objects`, `resources`, `transfers`, `users`).
- `irods/`: native iRODS wire protocol front end (`mod.rs`, `server.rs`, `conn.rs`, `packed.rs` single encoder/decoder per packed struct, `auth`, `access`, `admin`, `audit`, `avu`, `coll`, `data_obj`, `error`, `fd_info`, `fd_io`, `genquery`, `misc`, `obf`, `replica`, `replica_tokens`, `rule`, `specific_query`, `ticket`, `transfer`). Every handler decodes both `XML_PROT` and `NATIVE_PROT` (the C iCommands always use the latter).
- `irods_wire.rs`, `irods_native.rs`: framing, TLS, `packStruct` binary codec.
- `internal_api/`: internal RPC surface for the rule engine (`mod.rs`, `admin`, `data`, `genquery`, `meta`).
- `mover/`: the mover client (`mod.rs`, `http.rs`, `fake.rs`). The `Mover` trait (`HttpMover` in production, `FakeMover` in tests) does checked, chunked reads, writes and streaming copies against `rods-mover` (every response checked, catalog size and checksum from the mover's receipt) and is the only code that signs capability tickets. Use `state.mover` for any new data path; never send one body over the mover's 64 MiB limit.
- `auth.rs`, `pam_temp.rs`, `native_pw.rs`: `AuthProvider` trait (Argon2id), PAM temporary passwords, opt-in AES-256-GCM native secrets.
- `genquery1.rs`, `query.rs`: GenQuery1 and GenQuery2 execution.
- `acl.rs`, `resc.rs`, `tickets.rs`, `quota.rs`, `delay.rs`: catalog policy/scheduling helpers.
- `pep.rs`, `yoda/`: PEP dispatcher (23 `PepId` hooks) and Yoda-specific `AvuObserver` / lock cache.
- `audit.rs`: audit sinks (JSONL file, webhook, optional AMQP).
- `db_tests.rs`: PostgreSQL-backed integration test harness (`--features db-tests`).

Known gaps outside what Yoda exercises are tracked in [docs/core-gaps.md](docs/core-gaps.md).

### Migrations

| File | Content |
|---|---|
| `0001_initial_schema.sql` | Base catalog schema |
| `0002_milestone2_indexes.sql` | Membership, resource and ACL indexes |
| `0003_yoda_compat.sql` | Yoda / ICAT compatibility extensions |
| `0004_storage_backends.sql` | Resource kinds for all storage backends |
| `0005_genquery_indexes.sql` | GenQuery1 lookup and prefix indexes |
| `0006_irods51_gaps.sql` | iRODS 5.1 parity (coordinating resources, groupadmin, delay server, ...) |
| `0007_pam_temp_passwords.sql` | Nonces and expiry for PAM temporary passwords |
| `0008_public_group.sql` | The `public` group and its memberships |
| `0009_irods_checksum.sql` | `irods_checksum()`: iRODS `sha2:` spelling for hex checksums |
| `0010_legacy_id_defaults.sql` | Numeric `legacy_id` default and backfill on every catalog table |
| `0011_native_secret.sql` | `principals.native_secret`: opt-in encrypted password for native auth (`RODS_NATIVE_PASSWORDS`) |
| `0012_owner_acl.sql` | Explicit `own` ACL row for the owner of every collection and data object (trigger + backfill), as in iRODS |
| `0013_ticket_legacy_id.sql` | Numeric `tickets.legacy_id` (GenQuery `TICKET_ID`); tickets are dropped with their target |

## Security model

- **No secrets in environment variables.** `rods_core::secrets` loads secrets only from
  0600 files: `--<name>-file`, `$CREDENTIALS_DIRECTORY/<name>`, `/run/secrets/<name>`. A
  still-set legacy variable (`DATABASE_URL`, `RODS_ADMIN_PASSWORD`, ...) is a startup
  error. The rule engine and `rods-cli` follow the same rule. See README for the list.
- **Passwords** are Argon2id hashes in `principals.password_hash`. The admin is created by
  `rods-ctrl migrate` from the `admin_password` file (first run only); any password can be
  reset with `rods-ctrl set-password` or `iadmin moduser <user> password <pw>`.
- **Wire-protocol auth.** PAM (`pam_password`, `pam_interactive`, legacy `PAM_AUTH_REQUEST_AN`)
  verifies the hash and returns a temporary password. `native` accepts only those temporary
  passwords, checked as `md5(challenge || password)` against a fresh 64-hex-char challenge
  that is consumed on use. The temporary password is
  `HMAC-SHA256(key derived from ctrl_private_key, principal || nonce || password_hash)`, so the
  catalog stores no usable credential, every ctrl instance with the same key can verify it,
  and a password change revokes it. Lifetime: `RODS_PAM_PASSWORD_TTL_SECS` (14 days).
  With `RODS_NATIVE_PASSWORDS=1`, `native` also accepts the real password: each password set
  while the setting is on is kept in `principals.native_secret` as AES-256-GCM under
  `SHA-256("irods-ng/native-password-key/v1" || ctrl_private_key)`, bound to the principal id,
  and must still verify against the Argon2 hash before it is used (`native_pw.rs`).
- **Service-to-service.** rods-ctrl signs Ed25519 capability tickets that rods-mover
  verifies with the ctrl public key; the rule engine reaches rods-ctrl over a 0600 UDS
  checked with `SO_PEERCRED` (`RODS_RULE_ENGINE_UID`). `/v1/internal/*` is also on the public HTTP router, where it accepts only
  admins and callers presenting the internal secret; every internal op checks the
  calling user's permissions unless the rule engine elevates it (`as_admin`).

## Testing

All jobs below run in `.github/workflows/ci.yml` on every push and PR to `main`:

- **Lint**: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `python3 -m py_compile`, and `./scripts/check-layering.sh`.
- **Rule engine**: `ruff check --select BLE,E722 crates/rods-rule-engine` and `python -m unittest discover -v -s crates/rods-rule-engine/tests -t crates/rods-rule-engine`.
- **Build & Test**: `cargo test --workspace --locked` and release builds on Linux x86_64/ARM64 and macOS ARM64 (plus macOS x86_64 cross-compile).
- **Integration (PostgreSQL 16)**: `cargo test -p rods-ctrl --features db-tests --locked` (database-backed `catalog/` and `ops/` tests across HTTP, wire, and internal RPC), env-secret rejection, `/proc/<pid>/environ` leak check, CLI lifecycle, `scripts/test_auth_native.py` (PAM and native auth with python-irodsclient over TLS), `scripts/test_large_transfers.py --with-rules` (copies over 64 MiB, multi-threaded put/get, long rules), and `scripts/test_p0_regressions.py` (internal RPC access and ACLs, truncate, TLS preamble caps, HTTP move, renames of names with `_`/`%`/non-ASCII).
- **Integration (PgBouncer)**: `scripts/e2e-pgbouncer.sh` (transaction pooling mode).
- **Integration (stock Yoda, blocking)**: `scripts/yoda-e2e/run.sh` with `YODA_API_SUITE=1` — provisions unmodified `yoda-ruleset` + `yoda-portal`, runs `test_yoda_workflows.py` and Yoda's full pytest-bdd API suite (403 passed, 0 failed).
- **Integration (stock iCommands 5.1.0)**: `scripts/icommands/test_icommands.sh` and `scripts/icommands/test_native_password.sh` (`off` and `on`) against a fresh stack from `scripts/icommands/start-stack.sh`.
- **Security Audit**: `cargo audit`.
- **Local suites & packaging**: `scripts/start-rods-ng-yoda.sh`, `scripts/test_yoda_*.py`, `scripts/test_davrods.py`, `scripts/benchmark_*.py`, `scripts/e2e-m2.sh`, `scripts/test_storage_backends.py`, and the VirtualBox appliance in `packaging/virtualbox/`.
