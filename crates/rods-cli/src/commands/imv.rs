//! `imv`: move or rename a data object or collection.

use anyhow::Result;
use clap::Parser;
use rods_core::MovePathRequest;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;

/// Move or rename a data object or collection.
#[derive(Parser)]
pub struct Args {
    src: String,
    dst: String,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let src = resolve_logical_path(&args.src, api.session());
    let mut dst = resolve_logical_path(&args.dst, api.session());
    // As iCommands' imv: onto an existing collection means into it.
    let dst_is_coll = api.list_collection_raw(&dst).await?.status().is_success();
    if dst_is_coll {
        let name = src
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        dst = format!("{}/{name}", dst.trim_end_matches('/'));
    }
    api.move_path(&MovePathRequest {
        src: src.clone(),
        dst: dst.clone(),
    })
    .await?;
    println!("Moved {src} -> {dst}");
    Ok(())
}
