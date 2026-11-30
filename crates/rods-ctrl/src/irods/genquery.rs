//! `GEN_QUERY_AN` (GenQuery1) and its paging cursors.

use anyhow::Result;
use tracing::warn;

use crate::genquery1::{self, GenQuery1Req};
use crate::irods_wire::IrodsStream;
use crate::AppState;

use super::packed::{write_reply, write_status, Decode, GenQueryInp, GenQueryOut, NO_ROWS};
use super::*;

pub(super) async fn handle_gen_query(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?.clone();

    let GenQueryInp {
        max_rows,
        continue_inx,
        row_offset,
        options,
        selects: parsed_selects,
        conditions: parsed_conds,
    } = GenQueryInp::decode(conn, xml, raw_bytes)?;

    if continue_inx > 0 && max_rows == 0 {
        conn.cursors.remove(&continue_inx);
        write_status(stream, 0).await?;
        return Ok(());
    }

    let (gq_req, active_cursor) = if continue_inx > 0 {
        if let Some(cur) = conn.cursors.get(&continue_inx) {
            let mut r = cur.req.clone();
            r.max_rows = max_rows;
            r.row_offset = cur.next_offset;
            (r, Some(continue_inx))
        } else {
            write_genquery_no_rows(stream, conn).await?;
            return Ok(());
        }
    } else {
        (
            GenQuery1Req {
                selects: parsed_selects,
                conditions: parsed_conds,
                max_rows,
                row_offset,
                options,
            },
            None,
        )
    };

    match genquery1::execute_genquery1(&state.pool, claims.principal_id, claims.is_admin, &gq_req)
        .await
    {
        Ok(resp) => {
            if resp.rows.is_empty() {
                if let Some(cid) = active_cursor {
                    conn.cursors.remove(&cid);
                }
                write_genquery_no_rows(stream, conn).await?;
                return Ok(());
            }

            let out_continue = if resp.has_more {
                let cid = active_cursor.unwrap_or_else(|| {
                    let c = conn.next_cursor;
                    conn.next_cursor += 1;
                    c
                });
                conn.cursors.insert(
                    cid,
                    QueryCursor {
                        req: gq_req.clone(),
                        next_offset: gq_req.row_offset + resp.rows.len() as i32,
                    },
                );
                cid
            } else {
                if let Some(cid) = active_cursor {
                    conn.cursors.remove(&cid);
                }
                0
            };

            let out = GenQueryOut {
                cols: &resp.col_ids,
                rows: &resp.rows,
                continue_inx: out_continue,
                total_row_count: resp.total_row_count as i32,
            };
            write_reply(stream, conn, 0, &out).await?;
        }
        Err(e) => {
            warn!(error = %e, "GenQuery1 failed");
            return Err(IrodsError::new(SYS_INTERNAL_ERR, e.to_string()).into());
        }
    }
    Ok(())
}

/// `CAT_NO_ROWS_FOUND` with an empty `GenQueryOut_PI`, as iRODS sends it (rsGenQuery
/// always allocates the output struct). The 5.x iCommands free the struct they unpack from
/// the reply, so a reply without it crashes `imeta ls`, `iqstat` and friends.
pub(super) async fn write_genquery_no_rows(
    stream: &mut IrodsStream,
    conn: &ConnState,
) -> Result<()> {
    write_reply(stream, conn, CAT_NO_ROWS_FOUND, &NO_ROWS).await
}
