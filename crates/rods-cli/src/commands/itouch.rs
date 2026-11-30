//! `itouch`: create an empty data object.

use std::fs::{self, File};

use anyhow::Result;
use clap::Parser;

use super::iput;
use crate::api::ApiClient;
use crate::util::temp_path;

/// Create an empty data object.
#[derive(Parser)]
pub struct Args {
    /// Target resource
    #[arg(short = 'R', long)]
    resource: Option<String>,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'c', long = "no-create", hide = true)]
    _no_create: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'a', hide = true)]
    _access: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'm', hide = true)]
    _modify: bool,
    path: String,
}

pub async fn run(args: Args) -> Result<()> {
    let tmp = temp_path("itouch");
    File::create(&tmp)?;
    let res = async {
        let api = ApiClient::from_session()?;
        let put = iput::Args {
            resource: args.resource,
            ..iput::Args::new(tmp.clone(), args.path)
        };
        iput::put(&api, put).await
    }
    .await;
    let _ = fs::remove_file(&tmp);
    res
}
