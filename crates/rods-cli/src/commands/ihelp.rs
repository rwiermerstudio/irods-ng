//! `ihelp`: list the available commands.

use crate::session::{CLIENT_VERSION, IRODS_COMPAT_VERSION};

pub fn run() {
    println!(
        "irods-ng native iCommands (rods-cli {CLIENT_VERSION}, iRODS {IRODS_COMPAT_VERSION} compat):\n\
         \n  Session & Server:\n\
         \n    iinit, ienv, iexit, ipasswd, ipwd, icd, imiscsvrinfo, ihelp\n\
         \n  Data & Collections:\n\
         \n    ils, itree, imkdir, iput, iget, irm [-f|-U], irmtrash, imv, icp, irsync, ichksum, itouch, ireg, ibun, iphybun\n\
         \n  Metadata, ACLs & Queries:\n\
         \n    imeta, isysmeta, ichmod [inherit|noinherit], iquest, iquery\n\
         \n  Replication, Archive & Quotas:\n\
         \n    irepl, itrim, irestore, iquota, iticket\n\
         \n  Rules & Delay Queue:\n\
         \n    irule [-d], iqstat, iqmod, iqdel\n\
         \n  Administration:\n\
         \n    iadmin, igroupadmin, ilsresc, iuserinfo"
    );
}
