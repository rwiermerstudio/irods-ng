//! `isysmeta`: show and modify system metadata of a data object.

use anyhow::Result;
use clap::{Parser, Subcommand};
use rods_core::ModifySysMetaRequest;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;

/// Show or modify the system metadata of a data object.
#[derive(Parser)]
pub struct Args {
    #[command(subcommand)]
    op: Op,
}

#[derive(Subcommand)]
enum Op {
    /// Show the system metadata
    Ls { path: String },
    /// Modify the data type, comment or expiry
    Mod {
        path: String,
        /// datatype|comment|expiry
        field: String,
        #[arg(allow_hyphen_values = true)]
        value: String,
    },
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    match args.op {
        Op::Ls { path } => {
            let logical = resolve_logical_path(&path, api.session());
            let info = api.sysmeta(&logical).await?;
            println!("object_id: {}", info.object_id);
            println!("logical_path: {}", info.logical_path);
            println!("data_type_name: {}", info.data_type_name);
            println!("comment: {}", info.comment);
            println!("expiry_ts: {}", info.expiry_ts);
            println!("created_at: {}", info.created_at.to_rfc3339());
            println!("modified_at: {}", info.modified_at.to_rfc3339());
        }
        Op::Mod { path, field, value } => {
            let logical = resolve_logical_path(&path, api.session());
            api.modify_sysmeta(&ModifySysMetaRequest {
                logical_path: logical.clone(),
                field: field.clone(),
                value,
            })
            .await?;
            println!("Updated sysmeta '{field}' on {logical}");
        }
    }
    Ok(())
}
