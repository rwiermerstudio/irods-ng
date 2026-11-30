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
- **PEPs per front end.** Pre- and post-PEPs fire on all three front ends; ops called
  back from a rule run at the rule engine's PEP depth (`X-Rods-Pep-Depth`). The HTTP API
  still skips `acPostProcForPut` (`Profile::put_post_pep`) and the AVU PEPs (see below);
  see `Profile` in `crates/rods-ctrl/src/ctx.rs`.
- **Rule languages.** iRODS Rule Language support lives in the Python sidecar
  (`crates/rods-rule-engine`), not in the core.
- **API depth.** Several APIs are implemented only as far as Yoda and the iCommands need
  them. The iCommands compatibility report lists the open ones.
- **AVU PEPs.** `acPreProcForModifyAVUMetadata` and `acPostProcForModifyAVUMetadata` fire
  for `imeta` over the wire only. msiModAVUMetadata, msi_atomic_apply_metadata_operations
  and `/v1/avus` change AVUs without them (`Profile::avu_post_pep`), so a rule set that
  guards metadata through these PEPs is bypassed there.
- **ACL changes from rules.** The internal `set_acl` RPC takes the first principal with a
  given name in any zone and revokes on an access level it does not know
  (`Profile::principal_zone`, `crates/rods-ctrl/src/internal_api.rs`).
- **Outbox.** Every put, replication and trim writes an `outbox_events` row on all
  three front ends, but nothing publishes or prunes them yet, so the table only grows.
  A deployment that wants change events (or a bounded table) needs a consumer.
