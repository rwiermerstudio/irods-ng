//! `iput`: upload a file.
//!
//! The upload goes straight to the mover in parallel chunks: rods-ctrl issues a signed
//! capability ticket, the mover returns a signed receipt, and rods-ctrl commits it.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use rods_core::{CompleteUploadRequest, FinalizeMoverResponse, InitiateUploadRequest};

use crate::api::{send, send_json, ApiClient};
use crate::session::{current_collection, resolve_logical_path};

/// Size of the chunks uploaded and downloaded in parallel.
pub const CHUNK_SIZE: u64 = 16 * 1024 * 1024;

/// Upload a local file.
#[derive(Parser)]
pub struct Args {
    /// Overwrite an existing data object
    #[arg(short = 'f')]
    pub force: bool,
    /// Print the transfer rate
    #[arg(short = 'v')]
    pub verbose: bool,
    /// Target resource
    #[arg(short = 'R')]
    pub resource: Option<String>,
    /// Parallel transfers
    #[arg(short = 'N', default_value_t = 4)]
    pub threads: usize,
    pub local_file: PathBuf,
    /// Default: the file name in the current collection
    pub remote_path: Option<String>,
}

impl Args {
    /// `iput [-f] [-R resource] [-N threads] <local_file> <remote_path>`.
    pub fn new(local_file: PathBuf, remote_path: String) -> Self {
        Self {
            force: false,
            verbose: false,
            resource: None,
            threads: 4,
            local_file,
            remote_path: Some(remote_path),
        }
    }
}

pub async fn run(args: Args) -> Result<()> {
    put(&ApiClient::from_session()?, args).await
}

pub async fn put(api: &ApiClient, args: Args) -> Result<()> {
    let threads = args.threads.max(1);
    let local_path = args.local_file;
    let file_len = fs::metadata(&local_path)
        .with_context(|| format!("stat {}", local_path.display()))?
        .len();
    let fname = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid local filename"))?;

    let remote_logical = match &args.remote_path {
        Some(r) => resolve_logical_path(r, api.session()),
        None => format!("{}/{}", current_collection(api.session()), fname),
    };

    let started = Instant::now();

    // 1. Initiate upload with rods-ctrl -> get Ed25519 CapabilityTicket
    let init_resp = api
        .initiate_upload(&InitiateUploadRequest {
            logical_path: remote_logical,
            resource_name: args.resource,
            size_bytes: file_len,
            force: args.force,
        })
        .await?;

    // 2. Stream parallel chunks directly to rods-mover (zero DB / ctrl round-trips)
    let mut chunks = Vec::new();
    let mut offset = 0u64;
    if file_len == 0 {
        chunks.push((0u64, 0usize));
    } else {
        while offset < file_len {
            let len = (file_len - offset).min(CHUNK_SIZE) as usize;
            chunks.push((offset, len));
            offset += len as u64;
        }
    }

    let sem = Arc::new(tokio::sync::Semaphore::new(threads));
    let mut handles = Vec::new();
    let mover_base = init_resp.mover_url.trim_end_matches('/').to_string();

    for (off, len) in chunks {
        let permit = sem.clone().acquire_owned().await?;
        let client = api.http().clone();
        let local = local_path.clone();
        let url = format!(
            "{mover_base}/v1/chunks/{}?offset={off}",
            init_resp.replica_id
        );
        let ticket = init_resp.ticket.clone();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let buf = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                let mut data = vec![0u8; len];
                if len > 0 {
                    let f = File::open(&local)?;
                    f.read_exact_at(&mut data, off)?;
                }
                Ok(data)
            })
            .await??;

            send(client.put(&url).header("X-Rods-Ticket", &ticket).body(buf)).await?;
            Ok::<_, anyhow::Error>(())
        }));
    }

    for h in handles {
        h.await??;
    }

    // 3. Finalize on rods-mover -> get signed CommitReceipt with SHA-256
    let fin: FinalizeMoverResponse = send_json(
        api.http()
            .post(format!(
                "{mover_base}/v1/uploads/{}/finalize",
                init_resp.replica_id
            ))
            .header("X-Rods-Ticket", &init_resp.ticket),
    )
    .await?;

    // 4. Commit signed receipt to rods-ctrl
    api.complete_upload(&CompleteUploadRequest {
        signed_receipt: fin.signed_receipt,
    })
    .await?;

    if args.verbose {
        let secs = started.elapsed().as_secs_f64().max(0.001);
        let mb = fin.bytes_written as f64 / (1024.0 * 1024.0);
        println!(
            "   {:<30} {:.3} MB | {:.3} sec | {} thr | {:.3} MB/s | sha256:{}",
            fname,
            mb,
            secs,
            threads,
            mb / secs,
            &fin.sha256[..16]
        );
    }
    Ok(())
}
