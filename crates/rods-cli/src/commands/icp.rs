//! `icp`: copy a data object.

use std::fs;

use anyhow::Result;
use clap::Parser;

use super::{iget, iput};
use crate::api::ApiClient;
use crate::session::resolve_logical_path;
use crate::util::temp_path;

/// Copy a data object.
#[derive(Parser)]
pub struct Args {
    /// Target resource
    #[arg(short = 'R', long)]
    resource: Option<String>,
    /// Overwrite an existing target
    #[arg(short = 'f')]
    force: bool,
    /// Accepted for iCommands compatibility; the copy is always verified
    #[arg(short = 'K', hide = true)]
    _verify: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'r', hide = true)]
    _recursive: bool,
    src: String,
    dst: String,
}

/// Server-side copy of one data object (`POST /v1/objects/copy`): the data goes from mover
/// to mover and never through this client. `Ok(false)` when the server does not have the
/// endpoint (older rods-ctrl), so the caller can fall back to download + upload.
pub async fn server_copy(
    api: &ApiClient,
    src: &str,
    dst: &str,
    resource: Option<&str>,
    force: bool,
) -> Result<bool> {
    let src = resolve_logical_path(src, api.session());
    let dst = resolve_logical_path(dst, api.session());
    api.copy_object(&src, &dst, resource, force).await
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    if server_copy(
        &api,
        &args.src,
        &args.dst,
        args.resource.as_deref(),
        args.force,
    )
    .await?
    {
        return Ok(());
    }
    let tmp = temp_path("icp");
    let get_res = iget::get(&api, iget::Args::new(args.src, tmp.clone(), false)).await;
    if let Err(e) = get_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let put_res = iput::put(
        &api,
        iput::Args {
            resource: args.resource,
            ..iput::Args::new(tmp.clone(), args.dst)
        },
    )
    .await;
    let _ = fs::remove_file(&tmp);
    put_res
}
