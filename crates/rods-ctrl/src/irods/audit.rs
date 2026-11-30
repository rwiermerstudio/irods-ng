//! What the audit log records about a wire API call.

use rods_core::AuditTarget;

use crate::irods_wire::XmlDoc;

use super::*;

/// Map an iRODS API number to `(category, action, api_name, is_read)`.
/// Returns `None` for low-level transport/chunk/handshake frames that should not flood audit logs.
pub(super) fn classify_irods_api(
    api_num: i32,
) -> Option<(&'static str, &'static str, &'static str, bool)> {
    match api_num {
        AUTH_PLUG_REQ_AN | PAM_AUTH_REQUEST_AN => {
            Some(("auth", "auth.pam", "PAM_AUTH_REQUEST_AN", false))
        }
        AUTHENTICATION_APN => Some(("auth", "auth.pam_interactive", "AUTHENTICATION_APN", false)),
        AUTH_RESPONSE_AN => Some(("auth", "auth.native", "AUTH_RESPONSE_AN", false)),
        DATA_OBJ_CREATE_AN => Some(("data", "data.create", "DATA_OBJ_CREATE_AN", false)),
        DATA_OBJ_OPEN_AN => Some(("data", "data.open", "DATA_OBJ_OPEN_AN", true)),
        DATA_OBJ_PUT_AN => Some(("data", "data.put", "DATA_OBJ_PUT_AN", false)),
        DATA_OBJ_GET_AN => Some(("data", "data.get", "DATA_OBJ_GET_AN", true)),
        DATA_OBJ_CLOSE_AN => Some(("data", "data.close", "DATA_OBJ_CLOSE_AN", false)),
        REPLICA_OPEN_APN => Some(("data", "data.open", "REPLICA_OPEN_APN", true)),
        TOUCH_APN => Some(("data", "data.touch", "TOUCH_APN", false)),
        DATA_OBJECT_MODIFY_INFO_APN => Some((
            "data",
            "data.modify_info",
            "DATA_OBJECT_MODIFY_INFO_APN",
            false,
        )),
        GENQUERY2_AN => Some(("query", "query.genquery2", "GENQUERY2_AN", true)),
        SPECIFIC_QUERY_AN => Some(("query", "query.specific", "SPECIFIC_QUERY_AN", true)),
        TICKET_ADMIN_AN => Some(("ticket", "ticket.admin", "TICKET_ADMIN_AN", false)),
        DATA_OBJ_REPL_AN => Some(("data", "data.replicate", "DATA_OBJ_REPL_AN", false)),
        DATA_OBJ_TRIM_AN => Some(("data", "data.trim", "DATA_OBJ_TRIM_AN", false)),
        DATA_OBJ_PHYMV_AN => Some(("data", "data.phymv", "DATA_OBJ_PHYMV_AN", false)),
        REPLICA_CLOSE_APN => Some(("data", "data.close", "REPLICA_CLOSE_APN", false)),
        DATA_OBJ_UNLINK_AN => Some(("data", "data.delete", "DATA_OBJ_UNLINK_AN", false)),
        DATA_OBJ_RENAME_AN => Some(("data", "data.move", "DATA_OBJ_RENAME_AN", false)),
        DATA_OBJ_TRUNCATE_AN => Some(("data", "data.truncate", "DATA_OBJ_TRUNCATE_AN", false)),
        DATA_OBJ_CHKSUM_AN => Some(("data", "data.checksum", "DATA_OBJ_CHKSUM_AN", false)),
        DATA_OBJ_COPY_AN | DATA_OBJ_COPY_OLD_AN => {
            Some(("data", "data.copy", "DATA_OBJ_COPY_AN", false))
        }
        OBJ_STAT_AN => Some(("data", "data.stat", "OBJ_STAT_AN", true)),
        COLL_CREATE_AN => Some(("collection", "collection.create", "COLL_CREATE_AN", false)),
        RM_COLL_AN => Some(("collection", "collection.delete", "RM_COLL_AN", false)),
        OPEN_COLLECTION_AN => Some(("collection", "collection.list", "OPEN_COLLECTION_AN", true)),
        MOD_AVU_METADATA_AN => Some(("metadata", "metadata.modify", "MOD_AVU_METADATA_AN", false)),
        MOD_ACCESS_CONTROL_AN => Some(("acl", "acl.modify", "MOD_ACCESS_CONTROL_AN", false)),
        GENERAL_ADMIN_AN => Some(("admin", "admin.general", "GENERAL_ADMIN_AN", false)),
        EXEC_MY_RULE_AN => Some(("policy", "rule.exec", "EXEC_MY_RULE_AN", false)),
        GEN_QUERY_AN => Some(("query", "query.genquery1", "GEN_QUERY_AN", true)),
        _ => None,
    }
}

pub(super) fn extract_irods_target_hint(api_num: i32, xml: &str) -> AuditTarget {
    let d = XmlDoc::parse(xml);
    let field = |tag: &str| d.tag(tag).filter(|s| !s.is_empty()).map(str::to_string);
    let mut target = AuditTarget {
        logical_path: field("objPath").or_else(|| field("collName")),
        ..Default::default()
    };
    let details: &[(&str, &str)] = match api_num {
        GENERAL_ADMIN_AN => &[
            ("arg0", "op"),
            ("arg1", "target_kind"),
            ("arg2", "target_name"),
        ],
        MOD_AVU_METADATA_AN => {
            if let Some(p) = field("arg2") {
                target.logical_path = Some(p);
            }
            &[("arg0", "op"), ("arg3", "attr")]
        }
        _ => &[],
    };
    for (tag, key) in details {
        if let Some(v) = field(tag) {
            target.details.insert((*key).into(), v);
        }
    }
    target
}
