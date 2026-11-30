//! `iqstat`: list the delay queue.

use anyhow::Result;

use super::NoArgs;
use crate::api::ApiClient;

pub async fn run(_args: NoArgs) -> Result<()> {
    let api = ApiClient::from_session()?;
    let list = api.list_delay_rules().await?;
    println!("id\tuser\tstatus\tpriority\tnext_run\tfrequency\tname");
    for r in list {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            r.rule_exec_id,
            r.user_name,
            r.exe_status,
            r.priority,
            r.next_run_at.to_rfc3339(),
            r.exe_frequency,
            r.rule_name
        );
    }
    Ok(())
}
