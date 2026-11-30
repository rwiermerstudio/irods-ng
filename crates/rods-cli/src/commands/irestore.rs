//! `irestore`: restore a data object from an archive tier, or show the restore status.

use anyhow::Result;
use clap::Parser;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;

/// Restore an archived data object.
#[derive(Parser)]
pub struct Args {
    /// Only show the restore status
    #[arg(short = 's', long)]
    status: bool,
    /// Archive resource
    #[arg(short = 'R', long)]
    resource: Option<String>,
    /// Days to keep the restored copy
    #[arg(short = 'd', long)]
    days: Option<u32>,
    /// Standard|Expedited|Bulk
    #[arg(short = 't', long)]
    tier: Option<String>,
    path: String,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let logical_path = resolve_logical_path(&args.path, api.session());
    let mut query: Vec<(&str, String)> = vec![("path", logical_path)];
    if let Some(r) = args.resource {
        query.push(("resource", r));
    }
    if let Some(d) = args.days {
        query.push(("days", d.to_string()));
    }
    if let Some(t) = args.tier {
        query.push(("tier", t));
    }
    let val = api.restore(args.status, &query).await?;
    println!("{}", serde_json::to_string_pretty(&val)?);
    Ok(())
}
