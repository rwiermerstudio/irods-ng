//! `irm`: remove data objects (to the trash unless forced).

use anyhow::Result;
use clap::Parser;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;

/// Remove data objects.
#[derive(Parser)]
pub struct Args {
    /// Remove immediately instead of moving to the trash
    #[arg(short = 'f', long)]
    force: bool,
    /// Unregister only; keep the physical file
    #[arg(short = 'U', long)]
    unregister: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'r', hide = true)]
    _recursive: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'v', hide = true)]
    _verbose: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'V', hide = true)]
    _very_verbose: bool,
    #[arg(required = true)]
    paths: Vec<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    for p in &args.paths {
        let logical = resolve_logical_path(p, api.session());
        api.delete_object(&logical, args.force, args.unregister)
            .await?;
    }
    Ok(())
}
