//! `imeta`: list, add and remove AVUs.

use anyhow::Result;
use clap::{Parser, Subcommand};
use rods_core::{AvuItem, AvuMutationRequest};

use crate::api::ApiClient;
use crate::session::{resolve_logical_path, SessionFile};

/// List, add and remove AVUs.
#[derive(Parser)]
pub struct Args {
    #[command(subcommand)]
    op: Op,
}

#[derive(Subcommand)]
enum Op {
    /// List the AVUs of a target
    Ls {
        #[command(flatten)]
        target: Target,
    },
    /// Add an AVU
    Add(Avu),
    /// Remove an AVU
    Rm(Avu),
}

/// What the AVUs belong to: one of -d, -C, -R, -u.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct Target {
    /// Data object
    #[arg(short = 'd', value_name = "PATH")]
    object: Option<String>,
    /// Collection
    #[arg(short = 'C', value_name = "PATH")]
    collection: Option<String>,
    /// Resource
    #[arg(short = 'R', value_name = "NAME")]
    resource: Option<String>,
    /// User or group
    #[arg(short = 'u', value_name = "NAME")]
    user: Option<String>,
}

impl Target {
    /// The target kind and its path (logical path for objects and collections, else name).
    fn resolve(self, sess: &SessionFile) -> (&'static str, String) {
        match self {
            Target {
                object: Some(p), ..
            } => ("object", resolve_logical_path(&p, sess)),
            Target {
                collection: Some(p),
                ..
            } => ("collection", resolve_logical_path(&p, sess)),
            Target {
                resource: Some(n), ..
            } => ("resource", n),
            Target { user: Some(n), .. } => ("principal", n),
            _ => unreachable!("clap requires one target"),
        }
    }
}

#[derive(clap::Args)]
struct Avu {
    #[command(flatten)]
    target: Target,
    #[arg(allow_hyphen_values = true)]
    attribute: String,
    #[arg(allow_hyphen_values = true)]
    value: String,
    #[arg(allow_hyphen_values = true)]
    unit: Option<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    match args.op {
        Op::Ls { target } => {
            let (target_kind, logical) = target.resolve(api.session());
            let resp = api.list_avus(target_kind, &logical).await?;
            println!("AVUs defined for {target_kind} {}:", resp.logical_path);
            for a in resp.avus {
                println!("attribute: {}", a.attribute);
                println!("value: {}", a.value);
                println!("units: {}", a.unit);
                println!("----");
            }
        }
        Op::Add(avu) => api.add_avu(&mutation(avu, api.session())).await?,
        Op::Rm(avu) => api.remove_avu(&mutation(avu, api.session())).await?,
    }
    Ok(())
}

fn mutation(avu: Avu, sess: &SessionFile) -> AvuMutationRequest {
    let (target_kind, logical_path) = avu.target.resolve(sess);
    AvuMutationRequest {
        target_kind: target_kind.into(),
        logical_path,
        avu: AvuItem {
            attribute: avu.attribute,
            value: avu.value,
            unit: avu.unit.unwrap_or_default(),
        },
    }
}
