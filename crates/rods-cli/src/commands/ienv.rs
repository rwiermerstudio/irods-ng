//! `ienv`: show the session.

use anyhow::Result;

use super::NoArgs;
use crate::session::{current_collection, load_session, session_file_path};

pub fn run(_args: NoArgs) -> Result<()> {
    let sess = load_session()?;
    println!("rods_ng_version - 0.1.0");
    println!("irods_endpoint - {}", sess.endpoint);
    println!("irods_zone_name - {}", sess.zone_name);
    println!("irods_user_name - {}", sess.username);
    println!("irods_cwd - {}", current_collection(&sess));
    println!("irods_session_file - {}", session_file_path().display());
    Ok(())
}
