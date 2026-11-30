//! `ibun` (also `iphybun`): bundle a collection into a tar.gz data object, or extract one.
//!
//! The objects pass through this client: they are downloaded, packed with the system `tar`
//! and uploaded (or the reverse).

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use clap::Parser;

use super::{iget, iput};
use crate::api::ApiClient;
use crate::session::resolve_logical_path;
use crate::util::temp_path;

/// Create (-c) or extract (-x) a bundle.
#[derive(Parser)]
#[command(group = clap::ArgGroup::new("mode").required(true).multiple(true).args(["create", "extract"]))]
pub struct Args {
    /// Bundle the collection into the bundle object
    #[arg(short = 'c')]
    create: bool,
    /// Extract the bundle object into the collection
    #[arg(short = 'x')]
    extract: bool,
    /// Data type (tar, gzip, zip); always a tar.gz
    #[arg(short = 'D')]
    _data_type: Option<String>,
    /// Target resource
    #[arg(short = 'R', long)]
    resource: Option<String>,
    /// Accepted for iCommands compatibility; existing objects are always overwritten
    #[arg(short = 'f', hide = true)]
    _force: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'b', hide = true)]
    _bulk: bool,
    bundle: String,
    collection: String,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let bundle_path = resolve_logical_path(&args.bundle, api.session());
    let coll_path = resolve_logical_path(&args.collection, api.session());
    let work = temp_path("ibun");
    fs::create_dir_all(&work)?;
    let archive_file = work.join("bundle.tar.gz");
    let stage_dir = work.join("files");
    fs::create_dir_all(&stage_dir)?;

    let res = if args.create {
        create(
            &api,
            &bundle_path,
            &coll_path,
            &archive_file,
            &stage_dir,
            args.resource,
        )
        .await
    } else {
        extract(
            &api,
            &bundle_path,
            &coll_path,
            &archive_file,
            &stage_dir,
            args.resource,
        )
        .await
    };

    let _ = fs::remove_dir_all(&work);
    res
}

async fn create(
    api: &ApiClient,
    bundle_path: &str,
    coll_path: &str,
    archive_file: &Path,
    stage_dir: &Path,
    resource: Option<String>,
) -> Result<()> {
    let listing = api.list_collection(coll_path).await?;
    for obj in &listing.objects {
        let src = format!("{coll_path}/{}", obj.name);
        iget::get(api, iget::Args::new(src, stage_dir.join(&obj.name), false)).await?;
    }
    tar(&[
        "-czf",
        &archive_file.to_string_lossy(),
        "-C",
        &stage_dir.to_string_lossy(),
        ".",
    ])?;
    let put = iput::Args {
        force: true,
        resource,
        ..iput::Args::new(archive_file.to_path_buf(), bundle_path.to_string())
    };
    iput::put(api, put).await?;
    println!(
        "Bundled {} object(s) from {coll_path} -> {bundle_path}",
        listing.objects.len()
    );
    Ok(())
}

async fn extract(
    api: &ApiClient,
    bundle_path: &str,
    coll_path: &str,
    archive_file: &Path,
    stage_dir: &Path,
    resource: Option<String>,
) -> Result<()> {
    iget::get(
        api,
        iget::Args::new(bundle_path.to_string(), archive_file.to_path_buf(), false),
    )
    .await?;
    tar(&[
        "-xzf",
        &archive_file.to_string_lossy(),
        "-C",
        &stage_dir.to_string_lossy(),
    ])?;
    let _ = api.create_collection(coll_path, true).await;
    let mut count = 0usize;
    for entry in fs::read_dir(stage_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            let put = iput::Args {
                force: true,
                resource: resource.clone(),
                ..iput::Args::new(entry.path(), format!("{coll_path}/{fname}"))
            };
            iput::put(api, put).await?;
            count += 1;
        }
    }
    println!("Extracted {count} object(s) from {bundle_path} -> {coll_path}");
    Ok(())
}

/// Run the system `tar` with `args`.
fn tar(args: &[&str]) -> Result<()> {
    let status = std::process::Command::new("tar")
        .args(args)
        .status()
        .context("failed to invoke system 'tar'")?;
    if !status.success() {
        bail!("{} exited with status {status}", ["tar", args[0]].join(" "));
    }
    Ok(())
}
