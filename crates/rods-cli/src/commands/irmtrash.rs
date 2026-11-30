//! `irmtrash`: empty your trash.

use anyhow::Result;

use super::NoArgs;
use crate::api::ApiClient;
use crate::session::check_resp;

pub async fn run(_args: NoArgs) -> Result<()> {
    let api = ApiClient::from_session()?;
    let sess = api.session();
    let trash_coll = format!("/{}/trash/home/{}", sess.zone_name, sess.username);
    // The trash keeps the path below the home, as in iRODS: walk the whole tree.
    let mut pending = vec![trash_coll.clone()];
    let mut removed = 0usize;
    while let Some(coll) = pending.pop() {
        let resp = api.list_collection_raw(&coll).await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND && coll == trash_coll {
            println!("Trash is already empty.");
            return Ok(());
        }
        let listing: rods_core::ListCollectionResponse = check_resp(resp).await?.json().await?;
        for obj in listing.objects {
            let full = format!("{coll}/{}", obj.name);
            api.delete_object(&full, true, false).await?;
            removed += 1;
        }
        pending.extend(listing.subcollections.into_iter().map(|sub| {
            if sub.starts_with('/') {
                sub
            } else {
                format!("{coll}/{sub}")
            }
        }));
    }
    println!("Removed {removed} object(s) from {trash_coll}");
    Ok(())
}
