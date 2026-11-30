//! `irepl`: replicate a data object to another resource.

use anyhow::Result;
use clap::Parser;
use rods_core::ReplicateRequest;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;

/// Replicate a data object.
#[derive(Parser)]
pub struct Args {
    /// Target resource
    #[arg(short = 'R')]
    resource: Option<String>,
    path: String,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let logical_path = resolve_logical_path(&args.path, api.session());
    let resp = api
        .replicate(&ReplicateRequest {
            logical_path: logical_path.clone(),
            target_resource: args.resource,
        })
        .await?;
    println!(
        "Replicated {} -> resource '{}' (replica_num={}, size={}, sha256={})",
        logical_path, resp.resource_name, resp.replica_num, resp.size_bytes, resp.sha256
    );
    Ok(())
}
