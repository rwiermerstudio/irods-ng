//! `irsync`: synchronise local files and data objects by checksum.
//!
//! iRODS paths carry an `i:` prefix. Local -> iRODS, iRODS -> local and iRODS -> iRODS
//! (server-side copy) are supported; a target with the same checksum is skipped.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Result};
use clap::Parser;
use rods_core::ListCollectionResponse;

use super::{icp, iget, iput};
use crate::api::ApiClient;
use crate::session::resolve_logical_path;
use crate::util::{replica_sums, sha256_file, temp_path};

/// Synchronise files and collections: `irsync [-rK] [-R resource] [-N threads] <src | i:src> <dst | i:dst>`.
#[derive(Parser)]
pub struct Args {
    /// Recurse into collections and directories
    #[arg(short = 'r')]
    recursive: bool,
    /// Target resource
    #[arg(short = 'R', long)]
    resource: Option<String>,
    /// Parallel transfers
    #[arg(short = 'N')]
    threads: Option<usize>,
    /// Accepted for iCommands compatibility; checksums are always verified
    #[arg(short = 'K', hide = true)]
    _verify: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'a', hide = true)]
    _all: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 's', hide = true)]
    _size_only: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'l', hide = true)]
    _list_only: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'v', hide = true)]
    _verbose: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'V', hide = true)]
    _very_verbose: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(long = "link", hide = true)]
    _link: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'X', hide = true)]
    _exclude_from: Option<String>,
    /// Accepted for iCommands compatibility; ignored
    #[arg(long = "age", hide = true)]
    _age: Option<String>,
    src: String,
    dst: String,
}

/// Options shared by every step of an `irsync` run.
struct RsyncOpts {
    recursive: bool,
    resource: Option<String>,
    threads: Option<usize>,
}

impl RsyncOpts {
    /// `iput` arguments for one transfer.
    fn put_args(&self, local: PathBuf, remote: String, force: bool) -> iput::Args {
        iput::Args {
            force,
            resource: self.resource.clone(),
            threads: self.threads.unwrap_or(4),
            ..iput::Args::new(local, remote)
        }
    }
}

pub async fn run(args: Args) -> Result<()> {
    let opts = RsyncOpts {
        recursive: args.recursive,
        resource: args.resource,
        threads: args.threads,
    };
    let api = ApiClient::from_session()?;
    let sess = api.session();
    let trim = |p: &str| -> String {
        let t = p.trim_end_matches('/');
        if t.is_empty() {
            "/".to_string()
        } else {
            t.to_string()
        }
    };
    let src = &args.src;
    let dst = &args.dst;

    match (src.strip_prefix("i:"), dst.strip_prefix("i:")) {
        (None, Some(remote_dst)) => {
            let remote = trim(&resolve_logical_path(remote_dst, sess));
            local_to_remote(&api, Path::new(&trim(src)), &remote, &opts).await
        }
        (Some(remote_src), None) => {
            let remote = trim(&resolve_logical_path(remote_src, sess));
            remote_to_local(&api, &remote, Path::new(&trim(dst)), &opts).await
        }
        (Some(r_src), Some(r_dst)) => {
            let s = trim(&resolve_logical_path(r_src, sess));
            let d = trim(&resolve_logical_path(r_dst, sess));
            if let Some(listing) = api.list_collection_opt(&s).await {
                if !opts.recursive {
                    bail!("irsync: {s} is a collection; use -r");
                }
                return remote_coll(&api, &s, listing, &d, &opts).await;
            }
            let src_sums = remote_object_checksums(&api, &s)
                .await
                .ok_or_else(|| anyhow!("data object not found: {s}"))?;
            // Target may be an existing collection: copy into it under the same name.
            let d = if api.list_collection_opt(&d).await.is_some() {
                format!("{d}/{}", s.rsplit('/').next().unwrap_or(&s))
            } else {
                d
            };
            let dst_sums = remote_object_checksums(&api, &d).await;
            remote_object(&api, &s, &src_sums, &d, dst_sums.as_deref(), &opts).await
        }
        (None, None) => bail!("irsync requires at least one iRODS path prefixed with 'i:'"),
    }
}

/// Checksum of the remote data object at `logical`, if it exists.
async fn remote_object_checksums(api: &ApiClient, logical: &str) -> Option<Vec<String>> {
    let (coll, name) = logical.rsplit_once('/')?;
    let coll_path = if coll.is_empty() { "/" } else { coll };
    let listing = api.list_collection_opt(coll_path).await?;
    let obj = listing.objects.into_iter().find(|o| o.name == name)?;
    Some(replica_sums(&obj))
}

/// Copy one data object iRODS -> iRODS unless the target already has the same checksum.
async fn remote_object(
    api: &ApiClient,
    src: &str,
    src_checksums: &[String],
    dst: &str,
    dst_checksums: Option<&[String]>,
    opts: &RsyncOpts,
) -> Result<()> {
    if let Some(dst_sums) = dst_checksums {
        if src_checksums.iter().any(|s| dst_sums.contains(s)) {
            return Ok(());
        }
    }
    // The server verifies the copy against the mover's checksum of what it stored, which
    // covers -K.
    if icp::server_copy(
        api,
        src,
        dst,
        opts.resource.as_deref(),
        dst_checksums.is_some(),
    )
    .await?
    {
        return Ok(());
    }
    let tmp = temp_path("irsync");
    // iget verifies the catalog checksum of the source, which is what -K asks for.
    let got = iget::get(api, iget::Args::new(src.to_string(), tmp.clone(), true)).await;
    if let Err(e) = got {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let put_args = opts.put_args(tmp.clone(), dst.to_string(), dst_checksums.is_some());
    let put = iput::put(api, put_args).await;
    let _ = fs::remove_file(&tmp);
    put
}

/// Create the collection `path` (with parents) unless it exists.
async fn ensure_collection(api: &ApiClient, path: &str) -> Result<()> {
    if api.list_collection_opt(path).await.is_some() {
        return Ok(());
    }
    api.create_collection(path, true).await
}

async fn remote_coll(
    api: &ApiClient,
    src: &str,
    src_listing: ListCollectionResponse,
    dst: &str,
    opts: &RsyncOpts,
) -> Result<()> {
    ensure_collection(api, dst).await?;
    let dst_listing = api.list_collection_opt(dst).await;
    for obj in src_listing.objects {
        let dst_sums: Option<Vec<String>> = dst_listing.as_ref().and_then(|l| {
            l.objects
                .iter()
                .find(|o| o.name == obj.name)
                .map(replica_sums)
        });
        let src_sums = replica_sums(&obj);
        remote_object(
            api,
            &format!("{src}/{}", obj.name),
            &src_sums,
            &format!("{dst}/{}", obj.name),
            dst_sums.as_deref(),
            opts,
        )
        .await?;
    }
    for sub in src_listing.subcollections {
        let name = sub.rsplit('/').next().unwrap_or(&sub).to_string();
        let sub_src = format!("{src}/{name}");
        let Some(listing) = api.list_collection_opt(&sub_src).await else {
            bail!("cannot list collection {sub_src}");
        };
        Box::pin(remote_coll(
            api,
            &sub_src,
            listing,
            &format!("{dst}/{name}"),
            opts,
        ))
        .await?;
    }
    Ok(())
}

async fn local_to_remote(
    api: &ApiClient,
    local: &Path,
    remote: &str,
    opts: &RsyncOpts,
) -> Result<()> {
    if local.is_dir() {
        if !opts.recursive {
            bail!("irsync: {} is a directory; use -r", local.display());
        }
        ensure_collection(api, remote).await?;
        let mut entries: Vec<_> = fs::read_dir(local)?.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            Box::pin(local_to_remote(
                api,
                &e.path(),
                &format!("{remote}/{name}"),
                opts,
            ))
            .await?;
        }
        return Ok(());
    }
    if !local.is_file() {
        bail!(
            "irsync local source must be an existing file or directory: {}",
            local.display()
        );
    }
    let local_hash = sha256_file(local)?;
    if let Some(sums) = remote_object_checksums(api, remote).await {
        if sums.iter().any(|s| s == &local_hash) {
            return Ok(());
        }
    }
    iput::put(
        api,
        opts.put_args(local.to_path_buf(), remote.to_string(), true),
    )
    .await
}

async fn remote_to_local(
    api: &ApiClient,
    remote: &str,
    local: &Path,
    opts: &RsyncOpts,
) -> Result<()> {
    if let Some(listing) = api.list_collection_opt(remote).await {
        if !opts.recursive {
            bail!("irsync: {remote} is a collection; use -r");
        }
        fs::create_dir_all(local)?;
        for obj in listing.objects {
            let sums = replica_sums(&obj);
            let lp = local.join(&obj.name);
            if lp.is_file() && sums.contains(&sha256_file(&lp)?) {
                continue;
            }
            iget::get(
                api,
                iget::Args::new(format!("{remote}/{}", obj.name), lp, true),
            )
            .await?;
        }
        for sub in listing.subcollections {
            let name = sub.rsplit('/').next().unwrap_or(&sub).to_string();
            Box::pin(remote_to_local(
                api,
                &format!("{remote}/{name}"),
                &local.join(&name),
                opts,
            ))
            .await?;
        }
        return Ok(());
    }
    if local.is_file() {
        if let Some(sums) = remote_object_checksums(api, remote).await {
            if sums.contains(&sha256_file(local)?) {
                return Ok(());
            }
        }
    }
    iget::get(
        api,
        iget::Args::new(remote.to_string(), local.to_path_buf(), true),
    )
    .await
}
