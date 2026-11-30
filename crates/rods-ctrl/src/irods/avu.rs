//! `MOD_AVU_METADATA_AN` (`imeta`).

use anyhow::Result;
use tracing::warn;

use crate::irods_wire::IrodsStream;
use crate::AppState;

use super::packed::{Decode, ModAvuInp};
use super::*;

pub(super) async fn handle_mod_avu(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let ModAvuInp(args) = ModAvuInp::decode(conn, xml, raw)?;
    let op = args[0].clone();
    let obj_type = args[1].clone();
    let target = args[2].clone();
    let attr = args[3].clone();
    let val = args[4].clone();
    // `imeta mod <type> <target> <attr> <value> [<unit>] [n:<attr>] [v:<value>] [u:<unit>]`:
    // the unit is optional, so arg5 may already be the first change.
    let is_change = |a: &str| a.starts_with("n:") || a.starts_with("v:") || a.starts_with("u:");
    let (unit, changes): (String, Vec<String>) = if op == "mod" && is_change(&args[5]) {
        (
            String::new(),
            args[5..]
                .iter()
                .filter(|a| !a.is_empty())
                .cloned()
                .collect(),
        )
    } else {
        (
            args[5].clone(),
            args[6..]
                .iter()
                .filter(|a| !a.is_empty())
                .cloned()
                .collect(),
        )
    };

    use crate::ops::metadata::{ApplyReq, AvuOp, AvuPepNames, AvuTarget};
    let ctx = conn.op_ctx(state)?;
    let path = || {
        crate::path::LogicalPath::parse(&target)
            .map_err(|_| IrodsError::new(USER_FILE_DOES_NOT_EXIST, "target does not exist"))
    };
    let avu_target = match obj_type.as_str() {
        "-d" | "-D" => AvuTarget::Object(path()?),
        "-C" | "-c" => AvuTarget::Collection(path()?),
        "-u" | "-U" => AvuTarget::Principal {
            name: target.split('#').next().unwrap_or(&target).to_string(),
            zone: None,
        },
        "-R" | "-r" => AvuTarget::Resource(target.clone()),
        _ => return Err(IrodsError::new(USER_FILE_DOES_NOT_EXIST, "target does not exist").into()),
    };
    let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
    let op_ = match op.as_str() {
        "add" | "adda" => AvuOp::Add {
            attr: attr.clone(),
            value: val.clone(),
            unit: unit.clone(),
        },
        "set" => AvuOp::Set {
            attr: attr.clone(),
            value: val.clone(),
            unit: unit.clone(),
        },
        "rm" | "rmi" => AvuOp::Remove {
            attr: attr.clone(),
            value: Some(val.clone()),
            unit: opt(&unit),
            like: false,
        },
        // `imeta rmw`: attribute, value and unit are SQL LIKE patterns.
        "rmw" => AvuOp::Remove {
            attr: attr.clone(),
            value: Some(val.clone()),
            unit: opt(&unit),
            like: true,
        },
        "mod" => {
            if changes.is_empty() {
                return Err(
                    IrodsError::new(CAT_INVALID_ARGUMENT, "imeta mod needs n:, v: or u:").into(),
                );
            }
            let mut new = (attr.clone(), val.clone(), unit.clone());
            for c in &changes {
                if let Some(v) = c.strip_prefix("n:") {
                    new.0 = v.to_string();
                } else if let Some(v) = c.strip_prefix("v:") {
                    new.1 = v.to_string();
                } else if let Some(v) = c.strip_prefix("u:") {
                    new.2 = v.to_string();
                }
            }
            AvuOp::Modify {
                attr: attr.clone(),
                value: val.clone(),
                unit: unit.clone(),
                new,
            }
        }
        other => {
            warn!(op = other, "unsupported imeta operation");
            return Err(
                IrodsError::new(CAT_INVALID_ARGUMENT, "unsupported metadata operation").into(),
            );
        }
    };
    let req = ApplyReq {
        target: avu_target,
        ops: vec![op_],
        pep: AvuPepNames {
            option: op.clone(),
            target_type: obj_type.clone(),
            target: target.clone(),
        },
    };
    crate::ops::metadata::apply(&ctx, req).await?;
    write_api_ok(stream, conn).await?;
    Ok(())
}
