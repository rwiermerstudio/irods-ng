# Core gaps outside what Yoda exercises

Yoda is the reference user of irods-ng and its ruleset is the reference policy set the
suites run against, but the core must stay usable without it: with no rule engine, with a
different rule set, or with native Rust `PepHandler`s only. This file lists what the core
does not cover yet for such deployments. Add to it whenever an operation is moved into
the service layer (`ops/`) and a non-Yoda case turns out to be unimplemented.

## Known today

- **PEP coverage.** Only the 23 policy enforcement points in `crates/rods-ctrl/src/pep.rs`
  (`PepId`) are fired. Stock iRODS has many more dynamic PEPs (`pep_api_*_pre/post` for
  every API, `pep_resource_*`, `pep_database_*`).
- **PEPs per front end.** The ops fire the same pre- and post-PEPs whichever front end
  calls them (the per-front-end `Profile` switches are gone); ops called back from a rule
  run at the rule engine's PEP depth (`X-Rods-Pep-Depth`).
- **Rule languages.** iRODS Rule Language support lives in the Python sidecar
  (`crates/rods-rule-engine`), not in the core.
- **API depth.** Several APIs are implemented only as far as Yoda and the iCommands need
  them. The iCommands compatibility report lists the open ones.
- **AVU PEPs.** `acPreProcForModifyAVUMetadata` and `acPostProcForModifyAVUMetadata` fire
  for every AVU change, with `imeta`-style names derived where the caller sent none. That
  includes msi_atomic_apply_metadata_operations, which in iRODS fires only the
  `pep_api_atomic_apply_metadata_operations_*` PEPs, which irods-ng does not have.
- **ACL changes from rules.** The internal `set_acl` RPC revokes on an access level it
  does not know (`crates/rods-ctrl/src/internal_api/meta.rs`).
- **Session tickets.** Only the wire honours a session ticket (`iget -t`), and only for
  reads and stat: it grants access itself after an op says `Denied`. `OpCtx::ticket` is
  carried but no op reads it, so HTTP and rules cannot use tickets.
- **Outbox.** Every put, replication and trim writes an `outbox_events` row on all
  three front ends, but nothing publishes them yet. Rows older than
  `RODS_OUTBOX_RETENTION_HOURS` (default 168, `0` keeps them) are pruned every ten
  minutes. A deployment that wants change events needs a consumer.
