//! `iquota`: list, set and remove logical quotas on collections.

use anyhow::Result;
use clap::Parser;
use rods_core::SetLogicalQuotaRequest;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;

/// `iquota [collection]`, `iquota set <collection> <max_objects|none> <max_bytes|none>`,
/// or `iquota rm <collection>`.
#[derive(Parser)]
pub struct Args {
    args: Vec<String>,
}

/// A limit, or `none` for no limit.
fn parse_limit(s: &str) -> Result<Option<i64>> {
    Ok(if s.eq_ignore_ascii_case("none") {
        None
    } else {
        Some(s.parse()?)
    })
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let sess = api.session();
    match args.args.as_slice() {
        [op, coll, max_objects, max_bytes, ..] if op == "set" => {
            let q = api
                .set_quota(&SetLogicalQuotaRequest {
                    collection_path: resolve_logical_path(coll, sess),
                    max_objects: parse_limit(max_objects)?,
                    max_bytes: parse_limit(max_bytes)?,
                })
                .await?;
            println!(
                "Quota on {}: objects={}/{:?}, bytes={}/{:?}",
                q.collection_path, q.current_objects, q.max_objects, q.current_bytes, q.max_bytes
            );
        }
        [op, ..] if op == "set" => {
            anyhow::bail!("usage: iquota set <collection> <max_objects|none> <max_bytes|none>")
        }
        [op, coll, ..] if op == "rm" || op == "delete" => {
            let coll = resolve_logical_path(coll, sess);
            api.remove_quota(&coll).await?;
            println!("Removed logical quota on {coll}");
        }
        [op] if op == "rm" || op == "delete" => anyhow::bail!("usage: iquota rm <collection>"),
        rest => {
            let coll = rest.first().map(|p| resolve_logical_path(p, sess));
            let list = api.list_quotas(coll.as_deref()).await?;
            if list.is_empty() {
                println!("No logical quotas configured.");
            }
            for q in list {
                println!(
                    "{}\tobjects={}/{}\tbytes={}/{}",
                    q.collection_path,
                    q.current_objects,
                    q.max_objects
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "unlimited".into()),
                    q.current_bytes,
                    q.max_bytes
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "unlimited".into())
                );
            }
        }
    }
    Ok(())
}
