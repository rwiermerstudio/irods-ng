//! `iquery` (also `iquest`): run a GenQuery.

use anyhow::Result;
use clap::Parser;
use rods_core::QueryRequest;

use crate::api::ApiClient;

/// Run a GenQuery; the arguments are joined with spaces.
#[derive(Parser)]
pub struct Args {
    /// Only show the generated SQL and its parameters
    #[arg(long)]
    sql_only: bool,
    /// Print the raw response as JSON
    #[arg(long)]
    json: bool,
    /// Maximum number of rows
    #[arg(long)]
    limit: Option<i64>,
    /// Accepted for iCommands compatibility (`iquest --no-page`); ignored
    #[arg(long = "no-page", hide = true)]
    _no_page: bool,
    #[arg(required = true)]
    query: Vec<String>,
}

fn format_json_cell(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "NULL".to_string(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let resp = api
        .query(&QueryRequest {
            query: args.query.join(" "),
            sql_only: args.sql_only,
            limit: args.limit,
        })
        .await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }

    if args.sql_only {
        if let Some(sql) = resp.sql {
            println!("SQL:\n{sql}");
        }
        if let Some(params) = resp.params {
            println!("PARAMS:\n{}", serde_json::to_string(&params)?);
        }
        return Ok(());
    }

    println!("{}", resp.columns.join("\t"));
    for row in resp.rows {
        let line: Vec<String> = row.iter().map(format_json_cell).collect();
        println!("{}", line.join("\t"));
    }
    Ok(())
}
