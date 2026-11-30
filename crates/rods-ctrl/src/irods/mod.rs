//! Native iRODS TCP/TLS wire protocol server (port 1247) for rods-ng.
//! Allows unmodified python-irodsclient (PRC), Yoda Portal, and DavRODS to connect
//! directly to rods-ctrl as a drop-in iRODS catalog provider.

mod access;
mod admin;
mod audit;
mod auth;
mod avu;
mod coll;
mod conn;
mod data_obj;
mod error;
mod fd_info;
mod fd_io;
mod genquery;
mod misc;
mod obf;
mod packed;
mod replica;
mod rule;
mod server;
mod specific_query;
mod ticket;
mod replica_tokens;
mod transfer;

use std::collections::HashMap;

use anyhow::Result;
use rods_core::SessionClaims;
use uuid::Uuid;

use crate::genquery1::GenQuery1Req;
use crate::irods_wire::{build_rerror_xml, write_msg, write_msg_bytes, IrodsStream};
use crate::AppState;
pub(crate) use error::IrodsError;

// iRODS API numbers and error codes, shared with the internal RPC and the PEP dispatcher.
#[allow(unused_imports)]
pub(super) use rods_core::irods::{api::*, err::*, obj_type::*, open_flags::*};

pub(super) const MAX_OPEN_FILES: usize = 256;
pub(super) const MAX_OPEN_COLLS: usize = 64;

use conn::*;
pub use server::{serve_irods_protocol, set_server_version, ListenerOpts};
#[cfg(all(test, feature = "db-tests"))]
pub(crate) use server::handle_connection;

async fn write_api_err(
    stream: &mut IrodsStream,
    conn: &ConnState,
    code: i32,
    msg: &str,
) -> Result<()> {
    if conn.native_prot {
        write_msg_bytes(stream, "RODS_API_REPLY", code, &[], &[], &[]).await
    } else if msg.is_empty() {
        write_msg(stream, "RODS_API_REPLY", code, "", "", &[]).await
    } else {
        let err = build_rerror_xml(code, msg);
        write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await
    }
}

/// An API reply with status 0 and no body, in the session's protocol.
async fn write_api_ok(stream: &mut IrodsStream, _conn: &ConnState) -> Result<()> {
    packed::write_status(stream, 0).await
}

fn require_auth(conn: &ConnState) -> Result<&SessionClaims, IrodsError> {
    conn.claims
        .as_ref()
        .ok_or_else(|| IrodsError::new(CAT_INVALID_AUTHENTICATION, "not authenticated"))
}

