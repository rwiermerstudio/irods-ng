//! `ichksum`: show the catalog checksum of a data object.

use anyhow::{anyhow, Result};
use clap::Parser;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;
use crate::util::irods_sha2;

/// Show the checksum of a data object, in iRODS `sha2:<base64>` form.
#[derive(Parser)]
pub struct Args {
    /// Accepted for iCommands compatibility; ignored (checksums are always computed on write)
    #[arg(short = 'f', hide = true)]
    _force: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'a', hide = true)]
    _all: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'K', hide = true)]
    _verify: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'r', hide = true)]
    _recursive: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'v', hide = true)]
    _verbose: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'M', hide = true)]
    _admin: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(long = "silent", hide = true)]
    _silent: bool,
    path: String,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let target = resolve_logical_path(&args.path, api.session());
    let (coll, name) = target
        .rsplit_once('/')
        .ok_or_else(|| anyhow!("invalid logical path: {target}"))?;
    let coll_path = if coll.is_empty() { "/" } else { coll };
    let obj = api
        .list_collection(coll_path)
        .await?
        .objects
        .into_iter()
        .find(|o| o.name == name)
        .ok_or_else(|| anyhow!("data object not found: {target}"))?;
    let checksum = obj
        .replicas
        .first()
        .and_then(|r| r.checksum.as_deref())
        .unwrap_or("");
    println!("    {}    {}", obj.name, irods_sha2(checksum));
    Ok(())
}
