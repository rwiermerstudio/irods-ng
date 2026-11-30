//! `ils`: list a collection.

use anyhow::Result;
use clap::Parser;

use crate::api::ApiClient;
use crate::session::{current_collection, resolve_logical_path};

/// List a collection (default: the current one).
#[derive(Parser)]
pub struct Args {
    /// Long listing: one line per replica
    #[arg(short = 'l')]
    long: bool,
    /// Very long listing: also checksum and physical path
    #[arg(short = 'L')]
    very_long: bool,
    /// Show ACLs
    #[arg(short = 'A')]
    acls: bool,
    /// Collection or data object; if several are given, the last one is listed
    paths: Vec<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let sess = api.session();
    let long = args.long || args.very_long;
    let path = args
        .paths
        .last()
        .map(|t| resolve_logical_path(t, sess))
        .unwrap_or_else(|| current_collection(sess));

    if args.acls {
        let resp = api.list_acls(&path).await?;
        println!("{} ({}):", resp.path, resp.target_kind);
        println!("        ACL - owner: {}", resp.owner);
        for a in resp.acls {
            println!(
                "        ACL - {}#{} ({}): {} ({})",
                a.principal_name,
                a.zone_name,
                a.principal_kind,
                a.permission_name,
                a.permission_level
            );
        }
        if resp.target_kind != "collection" {
            return Ok(());
        }
    }

    let list = api.list_collection(&path).await?;
    println!("{}:", list.path);
    for obj in list.objects {
        if !long {
            println!("  {}", obj.name);
            continue;
        }
        for r in obj.replicas {
            let status_ch = if r.status == rods_core::ReplicaStatus::Good {
                '&'
            } else {
                'X'
            };
            println!(
                "  {:<12} {:>2} {:<15} {:>12} {} {} {}",
                obj.owner,
                r.replica_num,
                r.resource_name,
                r.size_bytes,
                r.modified_at.format("%Y-%m-%d.%H:%M"),
                status_ch,
                obj.name
            );
            if args.very_long {
                println!(
                    "        sha256:{}  {}",
                    r.checksum.as_deref().unwrap_or("-"),
                    r.physical_path
                );
            }
        }
    }
    for sub in list.subcollections {
        println!("  C- {sub}");
    }
    Ok(())
}
