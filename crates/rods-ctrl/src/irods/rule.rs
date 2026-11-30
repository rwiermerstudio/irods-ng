//! `EXEC_MY_RULE_AN` (`irule`): run a rule on the rule engine.

use anyhow::Result;
use rods_core::sign_payload;
use serde::{Deserialize, Serialize};

use crate::irods_wire::IrodsStream;
use crate::AppState;

use super::packed::{write_reply, Decode, ExecCmdOut, ExecMyRuleInp};
use super::*;

#[derive(Serialize)]
struct RuleEngineExecReq {
    rule_text: String,
    client_user: String,
    client_zone: String,
    proxy_user: String,
    proxy_zone: String,
    principal_id: String,
    is_admin: bool,
    session_token: String,
    /// INPUT parameters of the rule (`*name` -> value), from ExecMyRuleInp's MsParamArray.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    params: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct RuleEngineExecResp {
    status: i32,
    stdout: String,
    stderr: String,
}

pub(super) async fn handle_exec_rule(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?.clone();

    let ExecMyRuleInp {
        rule: rule_text,
        params,
    } = ExecMyRuleInp::decode(conn, xml, raw)?;
    let session_token = sign_payload(&claims, &state.ctrl_sk).unwrap_or_default();

    let (engine_client, engine_base) = state.pep.engine_http();
    let Some(engine_base) = engine_base else {
        return Err(IrodsError::new(SYS_INTERNAL_ERR, "rule engine not configured").into());
    };

    let payload = RuleEngineExecReq {
        rule_text,
        client_user: claims.username.clone(),
        client_zone: claims.zone_name.clone(),
        proxy_user: conn.proxy_user.clone(),
        proxy_zone: conn.proxy_zone.clone(),
        principal_id: claims.principal_id.to_string(),
        is_admin: claims.is_admin,
        session_token,
        params,
    };

    let resp = engine_client
        .post(format!("{engine_base}/v1/exec_rule"))
        .timeout(state.pep.rule_exec_timeout())
        .json(&payload)
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            let er: RuleEngineExecResp = r.json().await?;
            let reply_status = if er.status == 0 {
                0
            } else {
                FAIL_ACTION_ENCOUNTERED_ERR
            };
            let out = ExecCmdOut {
                stdout: &er.stdout,
                stderr: &er.stderr,
                status: er.status,
            };
            write_reply(stream, conn, reply_status, &out).await?;
        }
        Ok(r) => {
            let txt = r.text().await.unwrap_or_default();
            return Err(IrodsError::new(FAIL_ACTION_ENCOUNTERED_ERR, txt).into());
        }
        Err(e) => {
            return Err(
                IrodsError::new(SYS_INTERNAL_ERR, format!("rule engine unreachable: {e}")).into(),
            );
        }
    }
    Ok(())
}
