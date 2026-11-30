//! `iqmod`: modify a delay rule.

use anyhow::Result;
use clap::Parser;
use rods_core::ModifyDelayRuleRequest;

use crate::api::ApiClient;

/// Modify a rule on the delay queue.
#[derive(Parser)]
pub struct Args {
    rule_exec_id: String,
    /// priority|frequency|delay_seconds|rule_body|status
    field: String,
    #[arg(allow_hyphen_values = true)]
    value: String,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let updated = api
        .modify_delay_rule(
            &args.rule_exec_id,
            &ModifyDelayRuleRequest {
                field: args.field,
                value: args.value,
            },
        )
        .await?;
    println!(
        "Modified delay rule id={} (status={}, next_run={}, freq='{}')",
        updated.rule_exec_id, updated.exe_status, updated.next_run_at, updated.exe_frequency
    );
    Ok(())
}
