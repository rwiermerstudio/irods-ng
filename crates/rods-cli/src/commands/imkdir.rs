//! `imkdir`: create collections.

use anyhow::Result;
use clap::Parser;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;

/// Create collections.
#[derive(Parser)]
pub struct Args {
    /// Create missing parent collections
    #[arg(short = 'p')]
    parents: bool,
    #[arg(required = true)]
    collections: Vec<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    for p in &args.collections {
        let logical = resolve_logical_path(p, api.session());
        api.create_collection(&logical, args.parents).await?;
    }
    Ok(())
}
