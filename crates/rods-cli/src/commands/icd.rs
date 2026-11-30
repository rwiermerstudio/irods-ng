//! `icd`: change the current collection.

use anyhow::{Context, Result};
use clap::Parser;

use crate::api::ApiClient;
use crate::session::{check_resp, home_collection, resolve_logical_path, save_session};

/// Change the current collection (default: the home collection).
#[derive(Parser)]
pub struct Args {
    collection: Option<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let mut api = ApiClient::from_session()?;
    let target = match &args.collection {
        Some(c) => resolve_logical_path(c, api.session()),
        None => home_collection(api.session()),
    };
    let resp = api.list_collection_raw(&target).await?;
    check_resp(resp)
        .await
        .with_context(|| format!("collection does not exist or is not accessible: {target}"))?;
    api.session_mut().cwd = Some(target);
    save_session(api.session())?;
    Ok(())
}
