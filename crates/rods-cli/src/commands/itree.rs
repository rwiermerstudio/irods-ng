//! `itree`: show a collection tree.

use anyhow::Result;
use clap::Parser;

use crate::api::ApiClient;
use crate::session::{current_collection, resolve_logical_path};

/// Show the tree below a collection (default: the current one).
#[derive(Parser)]
pub struct Args {
    /// Maximum depth
    #[arg(short = 'L')]
    max_depth: Option<usize>,
    /// Collections only
    #[arg(short = 'c')]
    collections_only: bool,
    /// Collection; if several are given, the last one is shown
    paths: Vec<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let root = args
        .paths
        .last()
        .map(|t| resolve_logical_path(t, api.session()))
        .unwrap_or_else(|| current_collection(api.session()));
    println!("{root}");
    let (colls, objs) =
        print_tree(&api, &root, "", 0, args.max_depth, args.collections_only).await?;
    println!("\n{colls} collections, {objs} data objects");
    Ok(())
}

/// Print the entries below `path`; returns the number of collections and data objects.
async fn print_tree(
    api: &ApiClient,
    path: &str,
    prefix: &str,
    depth: usize,
    max_depth: Option<usize>,
    collections_only: bool,
) -> Result<(usize, usize)> {
    if max_depth.is_some_and(|m| depth >= m) {
        return Ok((0, 0));
    }
    let listing = api.list_collection(path).await?;

    let mut entries: Vec<(bool, String, String)> = Vec::new();
    for c in listing.subcollections {
        let label = c.rsplit('/').next().unwrap_or(&c).to_string();
        entries.push((true, label, c));
    }
    if !collections_only {
        for o in listing.objects {
            entries.push((false, o.name, String::new()));
        }
    }

    let mut coll_cnt = 0usize;
    let mut obj_cnt = 0usize;
    let total = entries.len();
    for (idx, (is_coll, label, full_path)) in entries.into_iter().enumerate() {
        let is_last = idx + 1 == total;
        let branch = if is_last { "└── " } else { "├── " };
        let child_prefix = if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}│   ")
        };
        if is_coll {
            coll_cnt += 1;
            println!("{prefix}{branch}{label}/");
            let (sc, so) = Box::pin(print_tree(
                api,
                &full_path,
                &child_prefix,
                depth + 1,
                max_depth,
                collections_only,
            ))
            .await?;
            coll_cnt += sc;
            obj_cnt += so;
        } else {
            obj_cnt += 1;
            println!("{prefix}{branch}{label}");
        }
    }
    Ok((coll_cnt, obj_cnt))
}
