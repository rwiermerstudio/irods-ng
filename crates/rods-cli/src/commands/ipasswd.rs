//! `ipasswd`: change the password of the logged-in user.

use std::io;

use anyhow::{bail, Result};
use clap::Parser;
use rods_core::ModifyUserRequest;

use crate::api::ApiClient;

/// Change your password (prompts if not given).
#[derive(Parser)]
pub struct Args {
    #[arg(allow_hyphen_values = true)]
    new_password: Option<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let username = api.session().username.clone();
    let new_pw = match args.new_password {
        Some(p) => p,
        None => {
            eprint!("New password for {username}: ");
            let mut buf = String::new();
            io::stdin().read_line(&mut buf)?;
            buf.trim_end_matches(&['\r', '\n'][..]).to_string()
        }
    };
    if new_pw.is_empty() {
        bail!("password must not be empty");
    }
    api.modify_user(
        &username,
        &ModifyUserRequest {
            field: "password".into(),
            value: new_pw,
        },
    )
    .await?;
    println!("Password updated for '{username}'");
    Ok(())
}
