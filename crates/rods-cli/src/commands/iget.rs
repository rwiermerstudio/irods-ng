//! `iget`: download a data object.
//!
//! The download comes straight from the mover in parallel byte ranges, with a capability
//! ticket from rods-ctrl, and is checked against the catalog checksum.

use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, bail, Result};
use clap::Parser;
use rods_core::InitiateDownloadRequest;

use super::iput::CHUNK_SIZE;
use crate::api::{send, ApiClient};
use crate::session::resolve_logical_path;
use crate::util::{normalize_sha256, sha256_file};

/// Download a data object.
#[derive(Parser)]
pub struct Args {
    /// Overwrite an existing local file
    #[arg(short = 'f')]
    pub force: bool,
    /// Print the transfer rate
    #[arg(short = 'v')]
    pub verbose: bool,
    /// Source resource
    #[arg(short = 'R')]
    pub resource: Option<String>,
    /// Parallel transfers
    #[arg(short = 'N', default_value_t = 4)]
    pub threads: usize,
    pub remote_path: String,
    /// Default: the data object name in the working directory
    pub local_file: Option<PathBuf>,
}

impl Args {
    /// `iget [-f] <remote_path> <local_file>`.
    pub fn new(remote_path: String, local_file: PathBuf, force: bool) -> Self {
        Self {
            force,
            verbose: false,
            resource: None,
            threads: 4,
            remote_path,
            local_file: Some(local_file),
        }
    }
}

pub async fn run(args: Args) -> Result<()> {
    get(&ApiClient::from_session()?, args).await
}

pub async fn get(api: &ApiClient, args: Args) -> Result<()> {
    let threads = args.threads.max(1);
    let remote_logical = resolve_logical_path(&args.remote_path, api.session());
    let default_name = Path::new(&remote_logical)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid remote path"))?
        .to_string();
    let local_path = args
        .local_file
        .unwrap_or_else(|| PathBuf::from(&default_name));
    if local_path.exists() && !args.force {
        bail!(
            "local file exists (use -f to overwrite): {}",
            local_path.display()
        );
    }

    let started = Instant::now();

    // 1. Request download ticket from rods-ctrl
    let init = api
        .initiate_download(&InitiateDownloadRequest {
            logical_path: remote_logical,
            resource_name: args.resource,
        })
        .await?;

    // Pre-create local file
    {
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&local_path)?;
        f.set_len(init.size_bytes)?;
    }

    // 2. Parallel byte-range download directly from rods-mover
    let mover_base = init.mover_url.trim_end_matches('/').to_string();
    let mut ranges = Vec::new();
    let mut offset = 0u64;
    while offset < init.size_bytes {
        let end = (offset + CHUNK_SIZE - 1).min(init.size_bytes - 1);
        ranges.push((offset, end));
        offset = end + 1;
    }

    let sem = Arc::new(tokio::sync::Semaphore::new(threads));
    let mut handles = Vec::new();
    for (start, end) in ranges {
        let permit = sem.clone().acquire_owned().await?;
        let client = api.http().clone();
        let local = local_path.clone();
        let url = format!("{mover_base}/v1/objects/{}", init.replica_id);
        let ticket = init.ticket.clone();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let data = send(
                client
                    .get(&url)
                    .header("X-Rods-Ticket", &ticket)
                    .header("Range", format!("bytes={start}-{end}")),
            )
            .await?
            .bytes()
            .await?;

            tokio::task::spawn_blocking(move || -> Result<()> {
                let f = OpenOptions::new().write(true).open(&local)?;
                f.write_all_at(&data, start)?;
                Ok(())
            })
            .await??;
            Ok::<_, anyhow::Error>(())
        }));
    }

    for h in handles {
        h.await??;
    }

    // 3. Verify SHA-256 against catalog checksum if present
    if let Some(expected_sha) = init.sha256 {
        let local = local_path.clone();
        let actual_sha = tokio::task::spawn_blocking(move || sha256_file(&local)).await??;
        if actual_sha != normalize_sha256(&expected_sha) {
            bail!("checksum mismatch: expected {expected_sha}, got {actual_sha}");
        }
    }

    if args.verbose {
        let secs = started.elapsed().as_secs_f64().max(0.001);
        let mb = init.size_bytes as f64 / (1024.0 * 1024.0);
        println!(
            "   {:<30} {:.3} MB | {:.3} sec | {} thr | {:.3} MB/s",
            default_name,
            mb,
            secs,
            threads,
            mb / secs
        );
    }
    Ok(())
}
