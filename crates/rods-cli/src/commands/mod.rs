//! One module per iCommand. Each module has an `Args` struct parsed by clap and a `run`
//! function; commands that other commands reuse (`iput`, `iget`, `icp`) also expose the
//! operation itself.

use anyhow::{bail, Result};
use clap::Parser;

pub mod iadmin;
pub mod ibun;
pub mod icd;
pub mod ichksum;
pub mod ichmod;
pub mod icp;
pub mod ienv;
pub mod iexit;
pub mod iget;
pub mod ihelp;
pub mod iinit;
pub mod ils;
pub mod imeta;
pub mod imiscsvrinfo;
pub mod imkdir;
pub mod imv;
pub mod ipasswd;
pub mod iput;
pub mod ipwd;
pub mod iqdel;
pub mod iqmod;
pub mod iqstat;
pub mod iquery;
pub mod iquota;
pub mod ireg;
pub mod irepl;
pub mod irestore;
pub mod irm;
pub mod irmtrash;
pub mod irsync;
pub mod irule;
pub mod isysmeta;
pub mod iticket;
pub mod itouch;
pub mod itree;
pub mod itrim;
pub mod iuserinfo;

/// Parse `args` as the arguments of `cmd`. On a usage error, or for `--help`, clap prints
/// the message and exits.
fn parse<T: Parser>(cmd: &str, args: &[String]) -> T {
    T::parse_from(std::iter::once(cmd).chain(args.iter().map(String::as_str)))
}

/// Run the iCommand `cmd` with `args` (the arguments after the command name).
pub async fn run(cmd: &str, args: &[String]) -> Result<()> {
    match cmd {
        "iinit" => iinit::run(parse(cmd, args)).await,
        "ienv" => ienv::run(parse(cmd, args)),
        "iexit" => iexit::run(parse(cmd, args)),
        "ipasswd" => ipasswd::run(parse(cmd, args)).await,
        "ipwd" => ipwd::run(parse(cmd, args)),
        "icd" => icd::run(parse(cmd, args)).await,
        "imiscsvrinfo" => imiscsvrinfo::run(parse(cmd, args)).await,
        "ihelp" | "--help" | "-h" => {
            ihelp::run();
            Ok(())
        }
        "iadmin" | "igroupadmin" => iadmin::run(parse(cmd, args)).await,
        "ilsresc" => iadmin::run_ilsresc(parse(cmd, args)).await,
        "iuserinfo" => iuserinfo::run(parse(cmd, args)).await,
        "imkdir" => imkdir::run(parse(cmd, args)).await,
        "ils" => ils::run(parse(cmd, args)).await,
        "itree" => itree::run(parse(cmd, args)).await,
        "iput" => iput::run(parse(cmd, args)).await,
        "iget" => iget::run(parse(cmd, args)).await,
        "irm" => irm::run(parse(cmd, args)).await,
        "irmtrash" => irmtrash::run(parse(cmd, args)).await,
        "imv" => imv::run(parse(cmd, args)).await,
        "icp" => icp::run(parse(cmd, args)).await,
        "irsync" => irsync::run(parse(cmd, args)).await,
        "ichksum" => ichksum::run(parse(cmd, args)).await,
        "itouch" => itouch::run(parse(cmd, args)).await,
        "ireg" => ireg::run(parse(cmd, args)).await,
        "ibun" | "iphybun" => ibun::run(parse(cmd, args)).await,
        "imeta" => imeta::run(parse(cmd, args)).await,
        "isysmeta" => isysmeta::run(parse(cmd, args)).await,
        "iquery" | "iquest" => iquery::run(parse(cmd, args)).await,
        "ichmod" => ichmod::run(parse(cmd, args)).await,
        "irepl" => irepl::run(parse(cmd, args)).await,
        "itrim" => itrim::run(parse(cmd, args)).await,
        "irestore" => irestore::run(parse(cmd, args)).await,
        "irule" => irule::run(parse(cmd, args)).await,
        "iqstat" => iqstat::run(parse(cmd, args)).await,
        "iqmod" => iqmod::run(parse(cmd, args)).await,
        "iqdel" => iqdel::run(parse(cmd, args)).await,
        "iticket" => iticket::run(parse(cmd, args)).await,
        "iquota" => iquota::run(parse(cmd, args)).await,
        other => bail!("unknown command: {other} (run 'ihelp' for available commands)"),
    }
}

/// Arguments of a command that takes none. As before the move to clap, anything given
/// (such as stock iCommands options like `iqstat -a`) is ignored.
#[derive(Parser)]
pub struct NoArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
    _ignored: Vec<String>,
}
