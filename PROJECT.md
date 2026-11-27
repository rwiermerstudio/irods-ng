# Project: rods-ng (Milestone 2)

## Architecture
- **Workspace Root**: `/home/antigravity/rods-ng` (Rust Cargo workspace, edition 2021, PostgreSQL 16 via `sqlx` runtime queries, Axum HTTP servers, Ed25519 signed session tokens & capability tickets).
- **Crate Boundaries**:
  - `crates/rods-core`: Shared API DTOs (`api.rs`), Ed25519 tickets/receipts/sessions (`ticket.rs`, adding `TicketOp::Delete`), and 10-level iRODS 5.x ACL permissions (`permissions.rs`).
  - `crates/rods-genquery2` *(new)*: Pure-Rust GenQuery2 compiler (lexer, recursive-descent AST parser, column catalog with multi-alias auto-joins, parameterized PostgreSQL SQL emitter with strict `EXISTS`/parenthesized-`WHERE` ACL guardrails and typed literal coercion). Zero DB dependency; heavily unit-tested.
  - `crates/rods-mover`: Stateless POSIX chunk data mover. Adds `DELETE /v1/objects/:replica_id` authorized by `TicketOp::Delete` for physical replica removal on `itrim`/`irm`.
  - `crates/rods-ctrl`: Stateless Control Plane (`axum` + `sqlx` + `reqwest` + `rods-genquery2`). Modularized into `acl.rs`, `resc.rs`, `repl.rs`, `query.rs`, and `main.rs`.
  - `crates/rods-cli`: BusyBox-style single binary dispatching via `argv[0]` (`iinit`, `ienv`, `iadmin`, `imkdir`, `ils`, `iput`, `iget`, `irm`, `imeta`, plus M2 commands: `iquery`/`iquest`, `ichmod`, `irepl`, `itrim`).
  - `migrations/`: Embedded `sqlx` SQL migrations (`0001_initial_schema.sql` + `0002_milestone2_indexes.sql`).

## Code Layout
- `Cargo.toml` — Workspace members (`rods-core`, `rods-genquery2`, `rods-ctrl`, `rods-mover`, `rods-cli`)
- `migrations/0001_initial_schema.sql` — Existing M0/M1 11-table schema (do not modify)
- `migrations/0002_milestone2_indexes.sql` — Additive indexes (`principal_memberships(member_id)`, `resources(parent_id)`, `acls(principal_id, target_kind, target_id)`) & coordinating resource column defaults
- `crates/rods-core/src/{lib.rs, permissions.rs, api.rs, ticket.rs}`
- `crates/rods-genquery2/{Cargo.toml, src/{lib.rs, lexer.rs, ast.rs, parser.rs, catalog.rs, compiler.rs}}`
- `crates/rods-mover/src/main.rs`
- `crates/rods-ctrl/{Cargo.toml, src/{main.rs, acl.rs, resc.rs, repl.rs, query.rs}}`
- `crates/rods-cli/src/main.rs`
- `scripts/install-symlinks.sh` — Creates BusyBox symlinks for all iCommands
- `tests/e2e_milestone2.sh` — Live E2E integration test harness (PG 16 + `rods-ctrl` + 2 `rods-mover` instances + cleanup)

## Feature Inventory
Every Survey & `ORIGINAL_REQUEST.md` feature assigned a milestone (none unassigned).

| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| F01 | 10-Level ACL Model & Core DTOs | `PermissionLevel` enum (10 iRODS 5.x levels + aliases `read`/`write`/`own`/`null`), `TicketOp::Delete`, ACL/Group/Hierarchy/Query/Replicate/Trim DTOs, `0002` indexes | M1 | ORIGINAL_REQUEST, survey_1/2/3 |
| F02 | GenQuery2 Grammar & AST | Full grammar: `SELECT [DISTINCT]`, `WHERE` (`AND`/`OR`/`NOT`, parens, `=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`, `LIKE`, `NOT LIKE`, `IN`, `BETWEEN`, `IS [NOT] NULL`), `CAST(expr AS type)`, aggregates (`COUNT`/`SUM`/`MIN`/`MAX`/`AVG` + `DISTINCT`), `GROUP BY`, `ORDER BY [ASC\|DESC]`, `OFFSET`, `LIMIT` / `FETCH FIRST N ROWS ONLY` | M1 | ORIGINAL_REQUEST, survey_3 |
| F03 | GenQuery2 Column Catalog & Auto-Joins | `COLL_*`, `DATA_*`, `RESC_*`, `USER_*`, `ZONE_*`, `META_DATA_*`, `META_COLL_*`, `META_RESC_*`, `META_USER_*`, `DATA_ACCESS_*`, `COLL_ACCESS_*` with multi-alias auto-joins | M1 | ORIGINAL_REQUEST, survey_1/3 |
| F04 | GenQuery2 Guardrails | `EXISTS(...)` ACLs by default (`JOIN` only when `*_ACCESS_*` projected), parenthesized user `WHERE` before `AND` ACLs, typed literal coercion (`$N::bigint` etc.), parameterized bindings, default `LIMIT` cap | M1 | ORIGINAL_REQUEST, survey_3 |
| F05 | GenQuery2 Unit Tests | Unit tests for grammar, multi-alias joins, `OR` + ACL safety, non-duplicating `COUNT`/`SUM`, typed coercion, SQL injection rejection | M1 | ORIGINAL_REQUEST, survey_3 |
| F06 | Mover Physical Delete | `DELETE /v1/objects/:replica_id` in `rods-mover` authorized via `TicketOp::Delete` | M1 | survey_2/3 |
| F07 | `POST /v1/query` Endpoint | Compiles via `rods-genquery2`, `--sql-only` mode, read-only tx + `SET LOCAL statement_timeout`, dynamic `sqlx` binding & JSON row decoding | M2 | ORIGINAL_REQUEST, survey_2 |
| F08 | ACL Endpoints & Group Management | `POST /v1/acls` (incl. `recursive`), `GET /v1/acls`, `POST /v1/groups`, `POST/DELETE /v1/groups/members` | M2 | ORIGINAL_REQUEST, survey_2/3 |
| F09 | Full ACL Enforcement | Enforce 10-level ACLs across `ils`, `imkdir`, `iput`, `iget`, `irm`, `imeta`, `iquery`, `ichmod`, `irepl`, `itrim` (admin bypass, owner implicit `own`, `principal_memberships` inheritance) | M2 | ORIGINAL_REQUEST, survey_2 |
| F10 | Composable Resource Hierarchies | `POST/DELETE /v1/resources/children` (cycle/kind checks), recursive tree resolution for `passthru`, `random`, `replication` on upload/download (with `replication` fan-out on `complete_upload`) | M2 | ORIGINAL_REQUEST, survey_2/3 |
| F11 | `irepl` & `itrim` Control Plane | `POST /v1/objects/replicate` (verified chunked transfer + SHA-256 receipt check), `POST /v1/objects/trim` (preserve `min_copies >= 1` + physical mover delete) | M2 | ORIGINAL_REQUEST, survey_2/3 |
| F12 | Milestone 2 CLI Commands | `iquery`/`iquest` (`--sql-only`, `--limit`, `--json`), `ichmod [-r]`, `ils -A`, `iadmin addchildtoresc/rmchildfromresc/mkgroup/atg/rfg` + optional mover/vault on `mkresc` + parent in `lr`, `irepl [-R]`, `itrim [-N] [-S]`, `imeta -R/-u`, symlink helper | M2 | ORIGINAL_REQUEST, survey_3 |
| F13 | Live E2E Integration Test & Cleanup | Live E2E suite against PG 16 + `rods-ctrl` + 2 `rods-mover` instances testing all M2 features across multiple users, plus full process & docker container cleanup | M3 | ORIGINAL_REQUEST, survey_2/3 |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | Foundation, GenQuery2 Compiler & Mover Delete | F01–F06 (`migrations/0002`, `rods-core`, `rods-genquery2` + 16 unit tests, `rods-mover` DELETE) | none | DONE (22/22 tests + live PG16 SQL verified) |
| M2 | Control Plane & CLI Integration | F07–F12 (`rods-ctrl` ACLs, groups, hierarchies, `irepl`/`itrim`, `/v1/query`; `rods-cli` commands + symlink helper) | M1 | IN_PROGRESS |
| M3 | Live E2E Integration Testing & Final Verification | F13 (Live E2E suite against PG 16 + `rods-ctrl` + 2 `rods-mover`s, full-project verification & audit, cleanup) | M2 | PLANNED |

## Interface Contracts

### 10-Level iRODS 5.x Permission Scale (`rods-core::permissions::PermissionLevel`)
| Level (`i16`) | Canonical Name | Aliases |
|---:|---|---|
| `0` | `null` | `none` |
| `1020` | `read_metadata` | |
| `1050` | `read_object` | `read` |
| `1060` | `create_metadata` | |
| `1080` | `modify_metadata` | |
| `1090` | `delete_metadata` | |
| `1100` | `create_object` | |
| `1120` | `modify_object` | `write` |
| `1130` | `delete_object` | |
| `1200` | `own` | |

### `rods-genquery2` Public API (`rods_genquery2`)
- `CompileContext { principal_id: Uuid, is_admin: bool, default_limit: i64, max_limit: i64 }`
- `SqlParam` enum: `Text(String)`, `Int64(i64)`, `Float64(f64)`, `Bool(bool)`, `Uuid(Uuid)`
- `CompiledQuery { sql: String, params: Vec<SqlParam>, columns: Vec<String> }`
- `compile(input: &str, ctx: &CompileContext) -> Result<CompiledQuery, GenQueryError>`
- Note: `CompileContext` also accepts an optional `override_limit: Option<i64>` (clamped to `max_limit`) or caller passes limit in query.

### HTTP API Contracts (`rods-ctrl` ↔ `rods-cli`)
- `POST /v1/query`: `QueryRequest { query, sql_only, limit }` → `QueryResponse { columns, rows, sql, params }`
- `POST /v1/acls`: `SetAclRequest { path, principal, permission, recursive }` → `200 OK`
- `GET /v1/acls?path=...`: → `ListAclsResponse { path, target_kind, owner, acls: Vec<AclEntry> }`
- `POST /v1/groups`: `CreateGroupRequest { name }` → `201 CREATED`
- `POST /v1/groups/members`: `GroupMemberRequest { group_name, username }` → `200 OK`
- `DELETE /v1/groups/members`: `GroupMemberRequest { group_name, username }` → `204 NO_CONTENT`
- `POST /v1/resources/children`: `ResourceChildRequest { parent_name, child_name }` → `200 OK`
- `DELETE /v1/resources/children`: `ResourceChildRequest { parent_name, child_name }` → `200 OK`
- `POST /v1/objects/replicate`: `ReplicateRequest { logical_path, target_resource: Option<String> }` → `ReplicateResponse { replica_id, replica_num, resource_name, size_bytes, sha256 }`
- `POST /v1/objects/trim`: `TrimRequest { logical_path, resource_name: Option<String>, min_copies: Option<usize> }` → `TrimResponse { trimmed_replicas: Vec<i32>, remaining_good_replicas: usize }`

### Mover Delete Contract (`rods-ctrl` ↔ `rods-mover`)
- `TicketOp::Delete` in `rods_core::ticket::TicketOp`
- `DELETE /v1/objects/:replica_id` with `X-Rods-Ticket` (`op == TicketOp::Delete`, matching `replica_id`) → `204 NO_CONTENT` (idempotent on `NotFound`)
