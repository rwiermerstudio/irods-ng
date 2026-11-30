//! `iexit`: log out (remove the session file).

use std::fs;

use anyhow::Result;

use super::NoArgs;
use crate::session::session_file_path;

pub fn run(_args: NoArgs) -> Result<()> {
    let p = session_file_path();
    if p.exists() {
        fs::remove_file(&p)?;
        println!("Logged out (removed {})", p.display());
    } else {
        println!("Not logged in");
    }
    Ok(())
}
