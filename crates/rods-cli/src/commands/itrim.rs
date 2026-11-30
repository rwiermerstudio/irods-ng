//! `itrim`: remove surplus replicas.

use anyhow::Result;
use clap::Parser;
use rods_core::TrimRequest;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;

/// Trim the replicas of a data object.
#[derive(Parser)]
pub struct Args {
    /// Minimum number of good replicas to keep
    #[arg(short = 'N')]
    min_copies: Option<usize>,
    /// Trim the replica on this resource
    #[arg(short = 'S')]
    resource: Option<String>,
    path: String,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let logical_path = resolve_logical_path(&args.path, api.session());
    let resp = api
        .trim(&TrimRequest {
            logical_path: logical_path.clone(),
            resource_name: args.resource,
            min_copies: args.min_copies,
        })
        .await?;
    println!(
        "Trimmed {:?} from {} (remaining good replicas: {})",
        resp.trimmed_replicas, logical_path, resp.remaining_good_replicas
    );
    Ok(())
}
