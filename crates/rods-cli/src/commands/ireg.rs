//! `ireg`: register a file that is already in a vault.

use std::fs;
use std::path::Path;

use anyhow::Result;
use clap::Parser;
use rods_core::RegisterObjectRequest;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;
use crate::util::sha256_file;

/// Register a physical file as a data object.
#[derive(Parser)]
pub struct Args {
    /// Resource that holds the file
    #[arg(short = 'R', long)]
    resource: Option<String>,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'f', hide = true)]
    _force: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'C', hide = true)]
    _collection: bool,
    /// Accepted for iCommands compatibility; the checksum is always computed
    #[arg(short = 'k', hide = true)]
    _checksum: bool,
    /// Accepted for iCommands compatibility; the checksum is always computed
    #[arg(short = 'K', hide = true)]
    _verify: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'r', hide = true)]
    _recursive: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(long = "repl", hide = true)]
    _repl: bool,
    physical_path: String,
    logical_path: String,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let phys = Path::new(&args.physical_path);
    let (size_bytes, checksum) = if phys.is_file() {
        let len = fs::metadata(phys)?.len() as i64;
        let hash = sha256_file(phys).ok();
        (len, hash)
    } else {
        (0, None)
    };
    let logical = resolve_logical_path(&args.logical_path, api.session());
    api.register_object(&RegisterObjectRequest {
        physical_path: args.physical_path.clone(),
        logical_path: logical.clone(),
        resource_name: args.resource,
        size_bytes,
        checksum,
    })
    .await?;
    println!("Registered {} -> {logical}", args.physical_path);
    Ok(())
}
