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
- **PEPs per front end.** Pre-PEPs fire on the iRODS wire protocol only, post-PEPs on the
  wire protocol and the internal RPC. The HTTP API fires none (decision D2 turns them on;
  see `Profile` in `crates/rods-ctrl/src/ctx.rs`).
- **Rule languages.** iRODS Rule Language support lives in the Python sidecar
  (`crates/rods-rule-engine`), not in the core.
- **API depth.** Several APIs are implemented only as far as Yoda and the iCommands need
  them. The iCommands compatibility report lists the open ones.
