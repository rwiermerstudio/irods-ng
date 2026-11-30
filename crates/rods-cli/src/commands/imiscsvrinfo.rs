//! `imiscsvrinfo`: show the server version and whether it matches this client.

use anyhow::Result;

use super::NoArgs;
use crate::api::ApiClient;
use crate::session::{versions_compatible, CLIENT_VERSION, IRODS_COMPAT_VERSION};

pub async fn run(_args: NoArgs) -> Result<()> {
    let api = ApiClient::from_session()?;
    let info = api.version().await?;
    let compat = versions_compatible(CLIENT_VERSION, &info.server_version);
    println!("rodsZone={}", info.zone_name);
    println!("relVersion=rods{}", info.irods_compat_version);
    println!("apiVersion={}", info.api_version);
    println!("serverVersion={}", info.server_version);
    println!("clientVersion={CLIENT_VERSION}");
    println!("clientCompatTarget=rods{IRODS_COMPAT_VERSION}");
    println!(
        "versionCompatible={}",
        if compat {
            "yes"
        } else {
            "NO (major.minor mismatch)"
        }
    );
    Ok(())
}
