//! `rods-cli`: iCommands for irods-ng over the rods-ctrl HTTP API.
//!
//! BusyBox-style: run as `rods-cli <command> [args]`, or through a symlink named after
//! the command (`ils`, `iput`, ...).

mod api;
mod commands;
mod session;
mod util;

use std::path::Path;

use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();
    let invoked = Path::new(&raw_args[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rods-cli");

    let (cmd, rest): (&str, &[String]) = if invoked == "rods-cli" {
        if raw_args.len() < 2 {
            commands::ihelp::run();
            return Ok(());
        }
        (&raw_args[1], &raw_args[2..])
    } else {
        (invoked, &raw_args[1..])
    };
    let _ = api::INVOKED_CMD.set(cmd.to_string());

    commands::run(cmd, rest).await
}
