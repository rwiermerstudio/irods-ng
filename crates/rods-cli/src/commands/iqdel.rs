//! `iqdel`: delete delay rules.

use anyhow::Result;
use clap::Parser;

use crate::api::ApiClient;

/// Delete rules from the delay queue.
#[derive(Parser)]
pub struct Args {
    #[arg(required = true)]
    rule_exec_ids: Vec<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    for id in &args.rule_exec_ids {
        api.delete_delay_rule(id).await?;
        println!("Deleted delay rule {id}");
    }
    Ok(())
}
