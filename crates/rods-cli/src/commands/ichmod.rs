//! `ichmod`: set permissions or ACL inheritance.

use anyhow::{bail, Result};
use clap::Parser;
use rods_core::SetAclRequest;

use crate::api::ApiClient;
use crate::session::resolve_logical_path;

/// `ichmod [-r] <permission> <user|group> <path>` or `ichmod [-r] <inherit|noinherit> <collection>`.
#[derive(Parser)]
pub struct Args {
    /// Apply to everything below the collection too
    #[arg(short = 'r')]
    recursive: bool,
    /// Accepted for iCommands compatibility (admin mode); ignored
    #[arg(short = 'M', hide = true)]
    _admin: bool,
    #[arg(required = true, num_args = 2..=3)]
    args: Vec<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let pos = &args.args;
    let (permission, principal, path) = match pos.as_slice() {
        [perm, coll] if matches!(perm.to_ascii_lowercase().as_str(), "inherit" | "noinherit") => {
            (perm.clone(), None, coll)
        }
        [perm, principal, path] => (perm.clone(), Some(principal.clone()), path),
        _ => bail!("usage: ichmod [-r] <permission> <user|group> <path> | ichmod [-r] <inherit|noinherit> <collection>"),
    };
    let path = resolve_logical_path(path, api.session());
    api.set_acl(&SetAclRequest {
        path: path.clone(),
        principal: principal.clone().unwrap_or_default(),
        permission: permission.clone(),
        recursive: args.recursive,
    })
    .await?;
    match principal {
        None => println!("Set '{permission}' on {path}"),
        Some(principal) => println!("Set ACL '{permission}' for '{principal}' on {path}"),
    }
    Ok(())
}
