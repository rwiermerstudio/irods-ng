//! `iuserinfo`: show a user and their groups.

use anyhow::{anyhow, Result};
use clap::Parser;

use crate::api::ApiClient;

/// Show a user (default: yourself) and the groups they are in.
#[derive(Parser)]
pub struct Args {
    user: Option<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let target = args.user.unwrap_or_else(|| api.session().username.clone());
    let user = api
        .list_users()
        .await?
        .into_iter()
        .find(|u| u.name == target)
        .ok_or_else(|| anyhow!("user not found: {target}"))?;
    let groups = api.list_groups().await?;

    println!("name: {}", user.name);
    println!("id: {}", user.principal_id);
    println!("type: {}", super::iadmin::role_name(&user.kind));
    println!("zone: {}", user.zone);
    for g in groups {
        if g.members.iter().any(|m| m == &user.name) {
            println!("member of group: {}", g.name);
        }
    }
    Ok(())
}
