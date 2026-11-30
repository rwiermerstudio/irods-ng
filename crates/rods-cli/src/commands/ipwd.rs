//! `ipwd`: print the current collection.

use anyhow::Result;

use super::NoArgs;
use crate::session::{current_collection, load_session};

pub fn run(_args: NoArgs) -> Result<()> {
    let sess = load_session()?;
    println!("{}", current_collection(&sess));
    Ok(())
}
