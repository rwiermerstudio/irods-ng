//! iRODS protocol numbers shared by the wire front end, the internal RPC used by the
//! rule engine, and the PEP dispatcher: API numbers, error codes and `open(2)` flags.
//!
//! The values are those of stock iRODS (`apiNumber.h`, `rodsErrorTable.h`, `fcntl.h`);
//! clients compare against them, so they must not change.

/// API numbers (`MsgHeader_PI.intInfo` of a `RODS_API_REQ`).
pub mod api {
    pub const DATA_OBJ_CREATE_AN: i32 = 601;
    pub const DATA_OBJ_OPEN_AN: i32 = 602;
    pub const DATA_OBJ_PUT_AN: i32 = 606;
    pub const DATA_OBJ_GET_AN: i32 = 608;
    pub const DATA_OBJ_COPY_OLD_AN: i32 = 613;
    pub const DATA_OBJ_UNLINK_AN: i32 = 615;
    pub const EXEC_MY_RULE_AN: i32 = 625;
    pub const OPR_COMPLETE_AN: i32 = 626;
    pub const DATA_OBJ_RENAME_AN: i32 = 627;
    pub const DATA_OBJ_CHKSUM_AN: i32 = 629;
    pub const DATA_OBJ_TRIM_AN: i32 = 632;
    pub const OBJ_STAT_AN: i32 = 633;
    pub const DATA_OBJ_TRUNCATE_AN: i32 = 652;
    pub const DATA_OBJ_CLOSE_AN: i32 = 673;
    pub const DATA_OBJ_LSEEK_AN: i32 = 674;
    pub const DATA_OBJ_READ_AN: i32 = 675;
    pub const DATA_OBJ_WRITE_AN: i32 = 676;
    pub const RM_COLL_AN: i32 = 679;
    pub const COLL_CREATE_AN: i32 = 681;
    pub const PROC_STAT_AN: i32 = 690;
    pub const DATA_OBJ_REPL_AN: i32 = 695;
    pub const DATA_OBJ_COPY_AN: i32 = 696;
    pub const DATA_OBJ_PHYMV_AN: i32 = 697;
    pub const GET_MISC_SVR_INFO_AN: i32 = 700;
    pub const GENERAL_ADMIN_AN: i32 = 701;
    pub const GEN_QUERY_AN: i32 = 702;
    pub const AUTH_REQUEST_AN: i32 = 703;
    pub const AUTH_RESPONSE_AN: i32 = 704;
    pub const MOD_AVU_METADATA_AN: i32 = 706;
    pub const MOD_ACCESS_CONTROL_AN: i32 = 707;
    pub const SPECIFIC_QUERY_AN: i32 = 722;
    pub const TICKET_ADMIN_AN: i32 = 723;
    pub const PAM_AUTH_REQUEST_AN: i32 = 725;
    pub const OPEN_COLLECTION_AN: i32 = 780;
    pub const READ_COLLECTION_AN: i32 = 781;
    pub const CLOSE_COLLECTION_AN: i32 = 782;
    pub const SSL_START_AN: i32 = 1100;
    pub const SSL_END_AN: i32 = 1101;
    pub const AUTH_PLUG_REQ_AN: i32 = 1201;
    pub const ZONE_REPORT_AN: i32 = 10205;
    pub const GENQUERY2_AN: i32 = 10221;
    pub const GET_FILE_DESCRIPTOR_INFO_APN: i32 = 20000;
    pub const DATA_OBJECT_MODIFY_INFO_APN: i32 = 20001;
    pub const REPLICA_OPEN_APN: i32 = 20003;
    pub const REPLICA_CLOSE_APN: i32 = 20004;
    pub const TOUCH_APN: i32 = 20007;
    pub const AUTHENTICATION_APN: i32 = 110000;
}

/// Error codes, as returned in `intInfo` of a `RODS_API_REPLY` and as rule `status`.
pub mod err {
    pub const SYS_RESC_DOES_NOT_EXIST: i32 = -78000;
    pub const SYS_RESC_QUOTA_EXCEEDED: i32 = -110000;
    pub const SYS_INVALID_INPUT_PARAM: i32 = -130000;
    pub const SYS_INTERNAL_ERR: i32 = -154000;
    pub const SYS_NOT_SUPPORTED: i32 = -169000;
    /// What stock iRODS answers for a missing logical path (stat, open, AVU target).
    /// (`OBJ_PATH_DOES_NOT_EXIST` is -358000 and is not used by the server.)
    pub const USER_FILE_DOES_NOT_EXIST: i32 = -310000;
    pub const OVERWRITE_WITHOUT_FORCE_FLAG: i32 = -312000;
    pub const USER_CHKSUM_MISMATCH: i32 = -314000;
    pub const INTERMEDIATE_REPLICA_ACCESS: i32 = -405000;
    pub const LOCKED_DATA_OBJECT_ACCESS: i32 = -406000;
    /// What iRODS answers when the storage resource fails a truncate.
    pub const UNIX_FILE_TRUNCATE_ERR: i32 = -528000;
    pub const CAT_SQL_ERR: i32 = -806000;
    pub const CAT_SUCCESS_BUT_WITH_NO_INFO: i32 = -807000;
    pub const CAT_NO_ROWS_FOUND: i32 = -808000;
    pub const CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME: i32 = -809000;
    pub const CAT_INVALID_ARGUMENT: i32 = -816000;
    pub const CAT_NO_ACCESS_PERMISSION: i32 = -818000;
    pub const CAT_COLLECTION_NOT_EMPTY: i32 = -821000;
    pub const CAT_INVALID_AUTHENTICATION: i32 = -826000;
    pub const CAT_INVALID_USER: i32 = -827000;
    pub const CAT_INSUFFICIENT_PRIVILEGE_LEVEL: i32 = -830000;
    pub const CAT_UNKNOWN_SPECIFIC_QUERY: i32 = -853000;
    pub const CAT_TICKET_INVALID: i32 = -890000;
    pub const FAIL_ACTION_ENCOUNTERED_ERR: i32 = -1097000;
    pub const SYS_FILE_DESC_OUT_OF_RANGE: i32 = -1806000;
    pub const SYS_REPLICA_ACCESS_TOKEN_INVALID: i32 = -1830000;
}

/// `open(2)` flags as clients send them in `DataObjInp_PI.openFlags` (Linux values).
pub mod open_flags {
    pub const O_WRONLY: i32 = 0o1;
    pub const O_RDWR: i32 = 0o2;
    /// Mask of the access mode bits (`O_RDONLY` is 0).
    pub const O_ACCMODE: i32 = 0o3;
    pub const O_CREAT: i32 = 0o100;
    pub const O_TRUNC: i32 = 0o1000;
}

/// iRODS `objType` in `RodsObjStat_PI` and collection listings.
pub mod obj_type {
    pub const DATA_OBJ_T: i32 = 1;
    pub const COLL_OBJ_T: i32 = 2;
}
