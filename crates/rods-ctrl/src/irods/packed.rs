//! The packed structs of the iRODS API, in either protocol: binary `NATIVE_PROT` or
//! `XML_PROT`. A request struct implements [`Packed`] (one decoder per protocol, the XML
//! message parsed once) and a reply struct [`Reply`] (one encoder per protocol); handlers
//! call [`Decode::decode`] and [`write_reply`] and never branch on the protocol.

use std::collections::HashMap;

use anyhow::Result;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::irods_native::{parse_data_obj_inp_native, NativeBuf, NativeReader};
pub(super) use crate::irods_native::{DataObjInp, OpenedDataObjInp};
use crate::irods_wire::{write_msg_bytes, xml_escape, IrodsStream, XmlDoc};

use super::{ConnState, IrodsError, CAT_INVALID_ARGUMENT};

// ---------------------------------------------------------------------------------------
// Requests

/// A request struct with a decoder for each protocol; `None` is a malformed body.
pub(super) trait Packed: Sized {
    /// The pack instruction's name, for errors.
    const PI: &'static str;
    fn native(r: &mut NativeReader<'_>) -> Option<Self>;
    fn xml(d: &XmlDoc) -> Option<Self>;
}

/// A request body in the connection's protocol.
pub(super) trait Decode: Sized {
    fn decode(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<Self, IrodsError>;
}

impl<T: Packed> Decode for T {
    fn decode(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<Self, IrodsError> {
        let v = if conn.native_prot {
            T::native(&mut NativeReader::new(raw))
        } else {
            T::xml(&XmlDoc::parse(xml))
        };
        v.ok_or_else(|| IrodsError::new(CAT_INVALID_ARGUMENT, format!("malformed {}", T::PI)))
    }
}

fn text(d: &XmlDoc, tag: &str) -> Option<String> {
    d.tag(tag).map(str::to_string)
}

/// A string field that clients may leave out; empty when they do.
fn text_or_empty(d: &XmlDoc, tag: &str) -> String {
    d.tag(tag).unwrap_or_default().to_string()
}

/// `DataObjInp_PI`.
impl Packed for DataObjInp {
    const PI: &'static str = "DataObjInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        parse_data_obj_inp_native(r)
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(DataObjInp {
            obj_path: text(d, "objPath")?,
            create_mode: d.num("createMode")?,
            open_flags: d.num("openFlags")?,
            offset: d.num("offset")?,
            data_size: d.num("dataSize")?,
            num_threads: d.num("numThreads")?,
            opr_type: d.num("oprType")?,
            kvp: d.kvp(),
        })
    }
}

/// `DataObjCopyInp_PI` (two `DataObjInp_PI`), as DATA_OBJ_COPY and DATA_OBJ_RENAME take it:
/// the source and destination paths.
pub(super) struct DataObjCopyInp {
    pub src: String,
    pub dst: String,
}

impl Packed for DataObjCopyInp {
    const PI: &'static str = "DataObjCopyInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let src = parse_data_obj_inp_native(r)?.obj_path;
        let dst = parse_data_obj_inp_native(r)?.obj_path;
        Some(DataObjCopyInp { src, dst })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        let mut paths = d.all("objPath").into_iter();
        Some(DataObjCopyInp {
            src: paths.next()?.to_string(),
            dst: paths.next()?.to_string(),
        })
    }
}

/// `OpenedDataObjInp_PI`.
impl Packed for OpenedDataObjInp {
    const PI: &'static str = "OpenedDataObjInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        Some(OpenedDataObjInp {
            l1desc_inx: r.get_i32()?,
            len: r.get_i32()?,
            whence: r.get_i32()?,
            opr_type: r.get_i32()?,
            offset: r.get_i64()?,
            bytes_written: r.get_i64()?,
        })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(OpenedDataObjInp {
            l1desc_inx: d.num("l1descInx")?,
            len: d.num("len")?,
            whence: d.num("whence")?,
            opr_type: d.num("oprType")?,
            offset: d.num("offset")?,
            bytes_written: d.num("bytesWritten")?,
        })
    }
}

/// `CollInpNew_PI`: `str collName; int flags; int oprType; struct KeyValPair_PI;`.
pub(super) struct CollInp {
    pub coll_name: String,
    pub kvp: HashMap<String, String>,
}

impl Packed for CollInp {
    const PI: &'static str = "CollInpNew_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let coll_name = r.get_cstr()?;
        let _flags = r.get_i32()?;
        let _opr_type = r.get_i32()?;
        Some(CollInp {
            coll_name,
            kvp: r.get_kvp(),
        })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(CollInp {
            coll_name: text(d, "collName")?,
            kvp: d.kvp(),
        })
    }
}

/// `INT_PI`: `int myInt;`.
pub(super) struct IntInp(pub i32);

impl Packed for IntInp {
    const PI: &'static str = "INT_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        r.get_i32().map(IntInp)
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        d.num("myInt").map(IntInp)
    }
}

/// `BinBytesBuf_PI`: `int buflen; char *buf(buflen);` (base64 in XML).
pub(super) struct BinBytes(pub Vec<u8>);

impl Packed for BinBytes {
    const PI: &'static str = "BinBytesBuf_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let n = r.get_i32()?.max(0) as usize;
        if n == 0 {
            return Some(BinBytes(Vec::new()));
        }
        r.get_bytes(n).map(|b| BinBytes(b.to_vec()))
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        B64.decode(d.tag("buf").unwrap_or_default().trim())
            .ok()
            .map(BinBytes)
    }
}

/// `pamAuthRequestInp_PI`: `str *pamUser; str *pamPassword; int timeToLive;`. A missing
/// user is the connection's client user.
pub(super) struct PamAuthRequestInp {
    pub user: Option<String>,
    pub password: String,
}

impl Packed for PamAuthRequestInp {
    const PI: &'static str = "pamAuthRequestInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let user = r.get_cstr();
        Some(PamAuthRequestInp {
            user,
            password: r.get_cstr().unwrap_or_default(),
        })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(PamAuthRequestInp {
            user: text(d, "pamUser"),
            password: text_or_empty(d, "pamPassword"),
        })
    }
}

/// `authPlugReqInp_PI`: `str auth_scheme_; str context_;`.
pub(super) struct AuthPlugReqInp {
    pub context: String,
}

impl Packed for AuthPlugReqInp {
    const PI: &'static str = "authPlugReqInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let _scheme = r.get_cstr();
        Some(AuthPlugReqInp {
            context: r.get_cstr().unwrap_or_default(),
        })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(AuthPlugReqInp {
            context: text_or_empty(d, "context_"),
        })
    }
}

/// `authResponseInp_PI`: `bin *response(RESPONSE_LEN); str *username;`. A missing or
/// empty user name is the connection's client user.
pub(super) struct AuthResponseInp {
    pub response: Option<Vec<u8>>,
    pub username: Option<String>,
}

impl Packed for AuthResponseInp {
    const PI: &'static str = "authResponseInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let response = r
            .get_bytes(crate::pam_temp::RESPONSE_LEN)
            .map(<[u8]>::to_vec);
        Some(AuthResponseInp {
            response,
            username: r.get_cstr().filter(|s| !s.is_empty()),
        })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(AuthResponseInp {
            response: d.tag("response").and_then(|b| B64.decode(b.trim()).ok()),
            username: text(d, "username"),
        })
    }
}

/// `N` string-pointer arguments named `{prefix}{first}` .. in XML (`ModAVUMetadataInp_PI`,
/// `ticketAdminInp_PI`, `specificQueryInp_PI`'s args).
fn str_args<const N: usize>(d: &XmlDoc, first: usize) -> [String; N] {
    std::array::from_fn(|i| text_or_empty(d, &format!("arg{}", i + first)))
}

/// `ModAVUMetadataInp_PI`: `str *arg0` .. `str *arg9`, then a `KeyValPair_PI`.
pub(super) struct ModAvuInp(pub [String; 10]);

impl Packed for ModAvuInp {
    const PI: &'static str = "ModAVUMetadataInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        Some(ModAvuInp(std::array::from_fn(|_| r.get_str_ptr())))
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(ModAvuInp(str_args(d, 0)))
    }
}

/// `ticketAdminInp_PI`: `str *arg1` .. `str *arg6`, then a `KeyValPair_PI`.
pub(super) struct TicketAdminInp(pub [String; 6]);

impl Packed for TicketAdminInp {
    const PI: &'static str = "ticketAdminInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        Some(TicketAdminInp(std::array::from_fn(|_| r.get_str_ptr())))
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(TicketAdminInp(str_args(d, 1)))
    }
}

/// `generalAdminInp_PI`: `str *arg0` .. `str *arg9`; the first six are used.
pub(super) struct GeneralAdminInp(pub [String; 6]);

impl Packed for GeneralAdminInp {
    const PI: &'static str = "generalAdminInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        Some(GeneralAdminInp(std::array::from_fn(|_| {
            r.get_cstr().unwrap_or_default()
        })))
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(GeneralAdminInp(str_args(d, 0)))
    }
}

/// `modAccessControlInp_PI`: `int recursiveFlag; str *accessLevel; str *userName;
/// str *zone; str *path;`.
pub(super) struct ModAccessControlInp {
    pub recursive: bool,
    pub access_level: String,
    pub user_name: String,
    pub zone: String,
    pub path: String,
}

impl Packed for ModAccessControlInp {
    const PI: &'static str = "modAccessControlInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        Some(ModAccessControlInp {
            recursive: r.get_i32()? != 0,
            access_level: r.get_str_ptr(),
            user_name: r.get_str_ptr(),
            zone: r.get_str_ptr(),
            path: r.get_str_ptr(),
        })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(ModAccessControlInp {
            recursive: d.num::<i32>("recursiveFlag")? != 0,
            access_level: text_or_empty(d, "accessLevel"),
            user_name: text_or_empty(d, "userName"),
            zone: text_or_empty(d, "zone"),
            path: text_or_empty(d, "path"),
        })
    }
}

/// `specificQueryInp_PI`: `str *sql; str *arg1` .. `str *arg10; int maxRows; ...`.
pub(super) struct SpecificQueryInp {
    pub sql: String,
    pub args: [String; 10],
}

impl Packed for SpecificQueryInp {
    const PI: &'static str = "specificQueryInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let sql = r.get_str_ptr();
        Some(SpecificQueryInp {
            sql,
            args: std::array::from_fn(|_| r.get_str_ptr()),
        })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(SpecificQueryInp {
            sql: text_or_empty(d, "sql"),
            args: str_args(d, 1),
        })
    }
}

/// `GenQueryInp_PI`: `int maxRows; int continueInx; int partialStartIndex; int options;
/// struct KeyValPair_PI; struct InxIvalPair_PI; struct InxValPair_PI;`.
pub(super) struct GenQueryInp {
    pub max_rows: i32,
    pub continue_inx: i32,
    pub row_offset: i32,
    pub options: i32,
    pub selects: Vec<(i32, i32)>,
    pub conditions: Vec<(i32, String)>,
}

impl Packed for GenQueryInp {
    const PI: &'static str = "GenQueryInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let (max_rows, continue_inx, row_offset, options) =
            (r.get_i32()?, r.get_i32()?, r.get_i32()?, r.get_i32()?);
        let _kvp = r.get_kvp();
        Some(GenQueryInp {
            max_rows,
            continue_inx,
            row_offset,
            options,
            selects: r.get_inx_ival_pair(),
            conditions: r.get_inx_val_pair(),
        })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(GenQueryInp {
            max_rows: d.num("maxRows")?,
            continue_inx: d.num("continueInx")?,
            row_offset: d
                .num("rowOffset")
                .or_else(|| d.num("partialStartIndex"))
                .unwrap_or(0),
            options: d.num("options")?,
            selects: d.inx_ival_pairs()?,
            conditions: d.inx_val_pairs()?,
        })
    }
}

/// `Genquery2Input_PI`: `str *query_string; str *zone; int sql_only; int column_mappings;`.
pub(super) struct GenQuery2Inp {
    pub query: String,
    pub sql_only: bool,
    pub column_mappings: bool,
}

impl Packed for GenQuery2Inp {
    const PI: &'static str = "Genquery2Input_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let query = r.get_str_ptr();
        let _zone = r.get_str_ptr();
        Some(GenQuery2Inp {
            query,
            sql_only: r.get_i32()? != 0,
            column_mappings: r.get_i32()? != 0,
        })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(GenQuery2Inp {
            query: text_or_empty(d, "query_string"),
            sql_only: d.num::<i32>("sql_only")? != 0,
            column_mappings: d.num::<i32>("column_mappings")? != 0,
        })
    }
}

/// `ExecMyRuleInp_PI`: `str myRule[META_STR_LEN]; struct RHostAddr_PI; struct KeyValPair_PI;
/// str outParamDesc[NAME_LEN]; struct *MsParamArray_PI;`: the rule text and its `*name`
/// input parameters.
pub(super) struct ExecMyRuleInp {
    pub rule: String,
    pub params: Vec<(String, String)>,
}

impl Packed for ExecMyRuleInp {
    const PI: &'static str = "ExecMyRuleInp_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let rule = r.get_cstr()?;
        // RHostAddr_PI: str hostAddr; str rodsZone; int port; int dummyInt;
        let _ = r.get_cstr();
        let _ = r.get_cstr();
        let _ = r.get_i32();
        let _ = r.get_i32();
        let _ = r.get_kvp();
        let _ = r.get_cstr(); // outParamDesc
        let mut params = Vec::new();
        if r.take_null_ptr() {
            return Some(ExecMyRuleInp { rule, params });
        }
        // MsParamArray_PI: int paramLen; int oprType; struct *MsParam_PI(paramLen);
        let n = r.get_i32().unwrap_or(0).clamp(0, 1024);
        let _ = r.get_i32();
        for _ in 0..n {
            if r.take_null_ptr() {
                continue;
            }
            // MsParam_PI: str *label; piStr *type; ?type *inOutStruct; struct *BinBytesBuf_PI;
            let label = r.get_str_ptr();
            let ty = r.get_str_ptr();
            let value = if r.take_null_ptr() {
                String::new()
            } else {
                match ty.as_str() {
                    "STR_PI" => r.get_cstr().unwrap_or_default(),
                    "INT_PI" => r.get_i32().map(|v| v.to_string()).unwrap_or_default(),
                    "DOUBLE_PI" => r.get_i64().map(|v| v.to_string()).unwrap_or_default(),
                    // Other types are not irule inputs; stop rather than misread the rest.
                    _ => break,
                }
            };
            if !r.take_null_ptr() {
                // BinBytesBuf_PI: int buflen; char *buf(buflen);
                let len = r.get_i32().unwrap_or(0).max(0) as usize;
                if !r.take_null_ptr() {
                    let _ = r.get_bytes(len);
                }
            }
            if label.starts_with('*') {
                params.push((label, value));
            }
        }
        Some(ExecMyRuleInp { rule, params })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        // `<MsParam_PI><label>*x</label><type>STR_PI</type><STR_PI><myStr>..</myStr>..`.
        let mut params: Vec<(String, String)> = Vec::new();
        let mut current: Option<(String, Option<String>)> = None;
        for (tag, text) in d.leaves() {
            match tag {
                "label" => {
                    if let Some((l, v)) = current.take() {
                        params.push((l, v.unwrap_or_default()));
                    }
                    current = text.starts_with('*').then(|| (text.to_string(), None));
                }
                "myStr" | "myInt" | "myDouble" | "myStrEx" => {
                    if let Some((_, v @ None)) = current.as_mut() {
                        *v = Some(text.to_string());
                    }
                }
                _ => {}
            }
        }
        if let Some((l, v)) = current {
            params.push((l, v.unwrap_or_default()));
        }
        Some(ExecMyRuleInp {
            rule: text_or_empty(d, "myRule"),
            params,
        })
    }
}

/// `ModDataObjMeta_PI` = `struct *DataObjInfo_PI; struct *KeyValPair_PI;`: the object path
/// (the first DataObjInfo field) and the keywords to apply (the trailing KeyValPair).
pub(super) struct ModDataObjMetaInp {
    pub path: String,
    pub kvp: HashMap<String, String>,
}

impl Packed for ModDataObjMetaInp {
    const PI: &'static str = "ModDataObjMeta_PI";
    fn native(r: &mut NativeReader<'_>) -> Option<Self> {
        let (path, kvp) = parse_mod_data_obj_meta_native(r.rest());
        Some(ModDataObjMetaInp { path, kvp })
    }
    fn xml(d: &XmlDoc) -> Option<Self> {
        Some(ModDataObjMetaInp {
            path: text_or_empty(d, "objPath"),
            kvp: d.kvps().pop().unwrap_or_default(),
        })
    }
}

/// The DataObjInfo tail before the KeyValPair differs between iRODS versions, so the
/// keywords are found as the key/value list that ends the message.
fn parse_mod_data_obj_meta_native(raw: &[u8]) -> (String, HashMap<String, String>) {
    let path = NativeReader::new(raw).get_cstr().unwrap_or_default();
    let start = path.len() + 1;
    // The rightmost match: string bytes never read as a small count, earlier zero runs can.
    for p in (start..raw.len().saturating_sub(3)).rev() {
        let n = i32::from_be_bytes([raw[p], raw[p + 1], raw[p + 2], raw[p + 3]]);
        if !(1..=64).contains(&n) {
            continue;
        }
        let mut r = NativeReader::new(&raw[p + 4..]);
        let strs: Vec<String> = (0..2 * n as usize).map_while(|_| r.get_cstr()).collect();
        if strs.len() == 2 * n as usize
            && p + 4 + consumed(&raw[p + 4..], 2 * n as usize) == raw.len()
        {
            let (keys, vals) = strs.split_at(n as usize);
            return (
                path,
                keys.iter().cloned().zip(vals.iter().cloned()).collect(),
            );
        }
    }
    (path, HashMap::new())
}

/// Bytes taken by `count` NUL-terminated strings at the start of `b` (or more than `b.len()`).
fn consumed(b: &[u8], count: usize) -> usize {
    let mut pos = 0;
    for _ in 0..count {
        match b[pos.min(b.len())..].iter().position(|&c| c == 0) {
            Some(i) => pos += i + 1,
            None => return usize::MAX / 2,
        }
    }
    pos
}

// ---------------------------------------------------------------------------------------
// Replies

/// A reply struct with an encoder for each protocol.
pub(super) trait Reply {
    fn native(&self, b: &mut NativeBuf);
    fn xml(&self) -> String;
}

/// An API reply with `status` and the body `v`, in the session's protocol.
pub(super) async fn write_reply<T: Reply + ?Sized>(
    stream: &mut IrodsStream,
    conn: &ConnState,
    status: i32,
    v: &T,
) -> Result<()> {
    write_reply_bs(stream, conn, status, v, &[]).await
}

/// Like [`write_reply`], with a byte stream after the body.
pub(super) async fn write_reply_bs<T: Reply + ?Sized>(
    stream: &mut IrodsStream,
    conn: &ConnState,
    status: i32,
    v: &T,
    bs: &[u8],
) -> Result<()> {
    let body = if conn.native_prot {
        let mut b = NativeBuf::new();
        v.native(&mut b);
        b.into_bytes()
    } else {
        v.xml().into_bytes()
    };
    write_msg_bytes(stream, "RODS_API_REPLY", status, &body, &[], bs).await
}

/// An API reply with `status` and no body (the same frame in both protocols).
pub(super) async fn write_status(stream: &mut IrodsStream, status: i32) -> Result<()> {
    write_msg_bytes(stream, "RODS_API_REPLY", status, &[], &[], &[]).await
}

/// `authRequestOut_PI`: `bin *challenge(CHALLENGE_LEN);` (raw in NATIVE_PROT).
pub(super) struct AuthRequestOut<'a>(pub &'a [u8]);

impl Reply for AuthRequestOut<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_bytes(self.0);
    }
    fn xml(&self) -> String {
        format!(
            "<authRequestOut_PI>\n<challenge>{}</challenge>\n</authRequestOut_PI>\n",
            B64.encode(self.0)
        )
    }
}

/// `MiscSvrInfo_PI`: `int serverType; int serverBootTime; str relVersion; str apiVersion;
/// str rodsZone;` (and a trailing empty certificate buffer in NATIVE_PROT).
pub(super) struct MiscSvrInfo<'a> {
    pub boot_time: i64,
    pub rel_version: &'a str,
    pub zone: &'a str,
}

impl Reply for MiscSvrInfo<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_i32(1);
        b.put_u32(self.boot_time as u32);
        b.put_cstr(self.rel_version);
        b.put_cstr("d");
        b.put_cstr(self.zone);
        b.put_i32(0); // BinBytesBuf_PI.buflen
        b.put_null_ptr(); // BinBytesBuf_PI.buf NULL
    }
    fn xml(&self) -> String {
        format!(
            "<MiscSvrInfo_PI>\n<serverType>1</serverType>\n<serverBootTime>{}</serverBootTime>\n<relVersion>{}</relVersion>\n<apiVersion>d</apiVersion>\n<rodsZone>{}</rodsZone>\n</MiscSvrInfo_PI>\n",
            self.boot_time,
            self.rel_version,
            xml_escape(self.zone)
        )
    }
}

/// The temporary password of a PAM login: `pamAuthRequestOut_PI` (`str *irodsPamPassword;`)
/// or, for AUTH_PLUG_REQ, `authPlugReqOut_PI` (`str result_;`).
pub(super) struct TempPasswordOut<'a> {
    pub password: &'a str,
    pub plugin: bool,
}

impl Reply for TempPasswordOut<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_cstr(self.password);
    }
    fn xml(&self) -> String {
        let pw = xml_escape(self.password);
        if self.plugin {
            format!("<authPlugReqOut_PI>\n<result_>{pw}</result_>\n</authPlugReqOut_PI>\n")
        } else {
            format!("<pamAuthRequestOut_PI>\n<irodsPamPassword>{pw}</irodsPamPassword>\n</pamAuthRequestOut_PI>\n")
        }
    }
}

/// `BinBytesBuf_PI` (base64 in XML).
pub(super) struct BinBytesOut<'a>(pub &'a [u8]);

impl Reply for BinBytesOut<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_bin_bytes_buf(self.0);
    }
    fn xml(&self) -> String {
        format!(
            "<BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{}</buf>\n</BinBytesBuf_PI>\n",
            self.0.len(),
            B64.encode(self.0)
        )
    }
}

/// `BytesBuf_PI`: `int buflen; char *buf(buflen);` (escaped text in XML).
pub(super) struct BytesBufOut<'a>(pub &'a str);

impl Reply for BytesBufOut<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_bin_bytes_buf(self.0.as_bytes());
    }
    fn xml(&self) -> String {
        format!(
            "<BytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{}</buf>\n</BytesBuf_PI>\n",
            self.0.len(),
            xml_escape(self.0)
        )
    }
}

/// `STR_PI`: `str myStr;`.
pub(super) struct StrOut<'a>(pub &'a str);

impl Reply for StrOut<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_cstr(self.0);
    }
    fn xml(&self) -> String {
        format!(
            "<STR_PI>\n<myStr>{}</myStr>\n</STR_PI>\n",
            xml_escape(self.0)
        )
    }
}

/// `fileLseekOut_PI`: `double offset;`.
pub(super) struct FileLseekOut(pub i64);

impl Reply for FileLseekOut {
    fn native(&self, b: &mut NativeBuf) {
        b.put_i64(self.0);
    }
    fn xml(&self) -> String {
        format!(
            "<fileLseekOut_PI>\n<offset>{}</offset>\n</fileLseekOut_PI>\n",
            self.0
        )
    }
}

/// `TransferStat_PI`: `int numThreads; double bytesWritten; int flags;` ("double" is a
/// 64-bit integer in iRODS pack instructions).
pub(super) struct TransferStat(pub i64);

impl Reply for TransferStat {
    fn native(&self, b: &mut NativeBuf) {
        b.put_i32(0);
        b.put_i64(self.0);
        b.put_i32(0);
    }
    fn xml(&self) -> String {
        format!(
            "<TransferStat_PI>\n<numThreads>0</numThreads>\n<bytesWritten>{}</bytesWritten>\n<flags>0</flags>\n</TransferStat_PI>\n",
            self.0
        )
    }
}

/// `PortalOprOut_PI`: `int status; int l1descInx; int numThreads; str chksum[NAME_LEN];
/// struct PortList_PI;` with an empty port list (no parallel ports).
pub(super) struct PortalOprOut<'a> {
    pub l1desc: i32,
    pub chksum: &'a str,
}

impl Reply for PortalOprOut<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_i32(0); // status
        b.put_i32(self.l1desc);
        b.put_i32(0); // numThreads
        b.put_cstr(self.chksum);
        // PortList_PI: int portNum; int cookie; int sock; int windowSize; str hostAddr;
        for _ in 0..4 {
            b.put_i32(0);
        }
        b.put_cstr("");
    }
    fn xml(&self) -> String {
        format!(
            "<PortalOprOut_PI>\n<status>0</status>\n<l1descInx>{}</l1descInx>\n<numThreads>0</numThreads>\n\
             <chksum>{}</chksum>\n<PortList_PI>\n<portNum>0</portNum>\n<cookie>0</cookie>\n<sock>0</sock>\n\
             <windowSize>0</windowSize>\n<hostAddr></hostAddr>\n</PortList_PI>\n</PortalOprOut_PI>\n",
            self.l1desc,
            xml_escape(self.chksum)
        )
    }
}

/// `RodsObjStat_PI`: `double objSize; int objType; int dataMode; str dataId; str chksum;
/// str ownerName; str ownerZone; str createTime; str modifyTime; struct *SpecColl_PI;`.
pub(super) struct RodsObjStat<'a> {
    pub size: i64,
    pub obj_type: i32,
    pub data_id: &'a str,
    pub chksum: &'a str,
    pub owner: &'a str,
    pub zone: &'a str,
    pub ctime: i64,
    pub mtime: i64,
}

impl Reply for RodsObjStat<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_i64(self.size);
        b.put_i32(self.obj_type);
        b.put_i32(0); // dataMode
        b.put_cstr(self.data_id);
        b.put_cstr(self.chksum);
        b.put_cstr(self.owner);
        b.put_cstr(self.zone);
        b.put_cstr(&format!("{:011}", self.ctime));
        b.put_cstr(&format!("{:011}", self.mtime));
        b.put_null_ptr(); // specColl NULL
    }
    fn xml(&self) -> String {
        format!(
            "<RodsObjStat_PI>\n<objSize>{}</objSize>\n<objType>{}</objType>\n<dataMode>0</dataMode>\n\
             <dataId>{}</dataId>\n<chksum>{}</chksum>\n<ownerName>{}</ownerName>\n<ownerZone>{}</ownerZone>\n\
             <createTime>{:011}</createTime>\n<modifyTime>{:011}</modifyTime>\n</RodsObjStat_PI>\n",
            self.size,
            self.obj_type,
            xml_escape(self.data_id),
            xml_escape(self.chksum),
            xml_escape(self.owner),
            xml_escape(self.zone),
            self.ctime,
            self.mtime
        )
    }
}

/// One collection entry of READ_COLLECTION: `CollEnt_PI`.
#[derive(Clone, Debug)]
pub(crate) struct CollEnt {
    pub obj_type: i32,
    pub coll_name: String,
    pub data_name: String,
    pub data_id: String,
    pub data_size: i64,
    pub create_time: i64,
    pub modify_time: i64,
    pub chksum: String,
    pub resource: String,
    pub phy_path: String,
    pub owner_name: String,
}

impl Reply for CollEnt {
    fn native(&self, b: &mut NativeBuf) {
        b.put_i32(self.obj_type);
        b.put_i32(0); // replNum
        b.put_i32(1); // replStatus
        b.put_i32(0); // dataMode
        b.put_i64(self.data_size);
        b.put_cstr(&self.coll_name);
        b.put_cstr(&self.data_name);
        b.put_cstr(&self.data_id);
        b.put_cstr(&format!("{:011}", self.create_time));
        b.put_cstr(&format!("{:011}", self.modify_time));
        b.put_cstr(&self.chksum);
        b.put_cstr(&self.resource);
        b.put_cstr(&self.resource); // resc_hier
        b.put_cstr(&self.phy_path);
        b.put_cstr(&self.owner_name);
        b.put_cstr("generic"); // dataType
        b.put_empty_spec_coll(); // embedded SpecColl_PI
    }
    fn xml(&self) -> String {
        format!(
            "<CollEnt_PI>\n\
             <objType>{}</objType>\n\
             <replNum>0</replNum>\n\
             <replStatus>1</replStatus>\n\
             <dataMode>0</dataMode>\n\
             <dataSize>{}</dataSize>\n\
             <collName>{}</collName>\n\
             <dataName>{}</dataName>\n\
             <dataId>{}</dataId>\n\
             <createTime>{:011}</createTime>\n\
             <modifyTime>{:011}</modifyTime>\n\
             <chksum>{}</chksum>\n\
             <resource>{}</resource>\n\
             <resc_hier>{}</resc_hier>\n\
             <phyPath>{}</phyPath>\n\
             <ownerName>{}</ownerName>\n\
             <specColl>0</specColl>\n\
             </CollEnt_PI>\n",
            self.obj_type,
            self.data_size,
            xml_escape(&self.coll_name),
            xml_escape(&self.data_name),
            xml_escape(&self.data_id),
            self.create_time,
            self.modify_time,
            xml_escape(&self.chksum),
            xml_escape(&self.resource),
            xml_escape(&self.resource),
            xml_escape(&self.phy_path),
            xml_escape(&self.owner_name),
        )
    }
}

/// `MAX_SQL_ATTR`: the fixed number of `SqlResult_PI` slots of a NATIVE_PROT GenQueryOut.
const MAX_SQL_ATTR: usize = 50;

/// `GenQueryOut_PI`: `int rowCnt; int attriCnt; int continueInx; int totalRowCount;
/// struct SqlResult_PI[MAX_SQL_ATTR];`, one `SqlResult_PI` (`int attriInx; int reslen;
/// str *value(rowCnt)(reslen);`) per column.
pub(super) struct GenQueryOut<'a> {
    /// The column ids.
    pub cols: &'a [i32],
    pub rows: &'a [Vec<String>],
    pub continue_inx: i32,
    pub total_row_count: i32,
}

impl GenQueryOut<'_> {
    /// The width of column `c`: its longest value plus the NUL.
    fn reslen(&self, c: usize) -> usize {
        self.rows.iter().map(|r| r[c].len()).max().unwrap_or(0) + 1
    }
}

/// The empty `GenQueryOut_PI` that goes with `CAT_NO_ROWS_FOUND`.
pub(super) const NO_ROWS: GenQueryOut<'static> = GenQueryOut {
    cols: &[],
    rows: &[],
    continue_inx: 0,
    total_row_count: 0,
};

impl Reply for GenQueryOut<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_i32(self.rows.len() as i32);
        b.put_i32(self.cols.len() as i32);
        b.put_i32(self.continue_inx);
        b.put_i32(self.total_row_count);
        for (c, id) in self.cols.iter().enumerate() {
            b.put_i32(*id);
            b.put_i32(self.reslen(c) as i32);
            for r in self.rows {
                b.put_cstr(&r[c]);
            }
        }
        for _ in self.cols.len()..MAX_SQL_ATTR {
            b.put_i32(0);
            b.put_i32(0);
            b.put_null_ptr();
        }
    }
    fn xml(&self) -> String {
        let mut out = format!(
            "<GenQueryOut_PI>\n<rowCnt>{}</rowCnt>\n<attriCnt>{}</attriCnt>\n<continueInx>{}</continueInx>\n<totalRowCount>{}</totalRowCount>\n",
            self.rows.len(),
            self.cols.len(),
            self.continue_inx,
            self.total_row_count
        );
        for (c, id) in self.cols.iter().enumerate() {
            out.push_str(&format!(
                "<SqlResult_PI>\n<attriInx>{id}</attriInx>\n<reslen>{}</reslen>\n",
                self.reslen(c)
            ));
            for r in self.rows {
                out.push_str("<value>");
                out.push_str(&xml_escape(&r[c]));
                out.push_str("</value>\n");
            }
            out.push_str("</SqlResult_PI>\n");
        }
        out.push_str("</GenQueryOut_PI>\n");
        out
    }
}

/// The reply of EXEC_MY_RULE: `MsParamArray_PI` with one `ruleExecOut` parameter of type
/// `ExecCmdOut_PI` (`struct BinBytesBuf_PI; struct BinBytesBuf_PI; int status;`).
pub(super) struct ExecCmdOut<'a> {
    pub stdout: &'a str,
    pub stderr: &'a str,
    pub status: i32,
}

impl Reply for ExecCmdOut<'_> {
    fn native(&self, b: &mut NativeBuf) {
        b.put_i32(1); // paramLen
        b.put_i32(0); // oprType
        b.put_cstr("ruleExecOut");
        b.put_cstr("ExecCmdOut_PI");
        // irule prints the buffers as C strings, so each carries its NUL terminator.
        for text in [self.stdout, self.stderr] {
            let mut buf = text.as_bytes().to_vec();
            buf.push(0);
            b.put_bin_bytes_buf(&buf);
        }
        b.put_i32(self.status);
        b.put_null_ptr(); // MsParam_PI.inpOutBuf
    }
    fn xml(&self) -> String {
        let b64 = |s: &str| {
            if s.is_empty() {
                "AA==".to_string()
            } else {
                B64.encode(s.as_bytes())
            }
        };
        format!(
            "<MsParamArray_PI>\n<paramLen>1</paramLen>\n<oprType>0</oprType>\n\
             <MsParam_PI>\n<label>ruleExecOut</label>\n<type>ExecCmdOut_PI</type>\n\
             <ExecCmdOut_PI>\n\
             <BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{}</buf>\n</BinBytesBuf_PI>\n\
             <BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{}</buf>\n</BinBytesBuf_PI>\n\
             <status>{}</status>\n\
             </ExecCmdOut_PI>\n</MsParam_PI>\n</MsParamArray_PI>\n",
            self.stdout.len(),
            b64(self.stdout),
            self.stderr.len(),
            b64(self.stderr),
            self.status
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENED: &str =
        "<OpenedDataObjInp_PI><l1descInx>3</l1descInx><len>10</len><whence>0</whence>\
        <oprType>0</oprType><offset>5</offset><bytesWritten>0</bytesWritten></OpenedDataObjInp_PI>";

    fn xml_conn() -> ConnState {
        ConnState::new("tempZone", None)
    }

    fn native_conn() -> ConnState {
        let mut c = ConnState::new("tempZone", None);
        c.native_prot = true;
        c
    }

    #[test]
    fn opened_data_obj_inp_xml() {
        let d = OpenedDataObjInp::decode(&xml_conn(), OPENED, &[]).unwrap();
        assert_eq!((d.l1desc_inx, d.len, d.offset), (3, 10, 5));
    }

    #[test]
    fn malformed_fields_are_errors_not_defaults() {
        let conn = xml_conn();
        let bad = OPENED.replace("<len>10</len>", "<len>ten</len>");
        assert_eq!(
            OpenedDataObjInp::decode(&conn, &bad, &[])
                .err()
                .unwrap()
                .code,
            CAT_INVALID_ARGUMENT
        );
        let missing = OPENED.replace("<offset>5</offset>", "");
        assert_eq!(
            OpenedDataObjInp::decode(&conn, &missing, &[])
                .err()
                .unwrap()
                .code,
            CAT_INVALID_ARGUMENT
        );
        let no_path = "<DataObjInp_PI><createMode>0</createMode></DataObjInp_PI>";
        assert_eq!(
            DataObjInp::decode(&conn, no_path, &[]).err().unwrap().code,
            CAT_INVALID_ARGUMENT
        );
        assert!(IntInp::decode(&conn, "<INT_PI><myInt>x</myInt></INT_PI>", &[]).is_err());

        let native = native_conn();
        // objPath, then the body ends before createMode.
        assert_eq!(
            DataObjInp::decode(&native, "", b"/z/a\0\0\0")
                .err()
                .unwrap()
                .code,
            CAT_INVALID_ARGUMENT
        );
        assert_eq!(
            OpenedDataObjInp::decode(&native, "", &[0, 0, 0, 3])
                .err()
                .unwrap()
                .code,
            CAT_INVALID_ARGUMENT
        );
        assert!(CollInp::decode(&native, "", b"/z/c\0").is_err());
    }

    #[test]
    fn data_obj_inp_keywords_are_its_own() {
        let xml = "<DataObjInp_PI><objPath>/z/a</objPath><createMode>0</createMode><openFlags>0</openFlags>\
            <offset>0</offset><dataSize>-1</dataSize><numThreads>0</numThreads><oprType>0</oprType>\
            <KeyValPair_PI><ssLen>2</ssLen><keyWord>forceFlag</keyWord><keyWord>destRescName</keyWord>\
            <svalue></svalue><svalue>demoResc</svalue></KeyValPair_PI></DataObjInp_PI>";
        let d = DataObjInp::decode(&xml_conn(), xml, &[]).unwrap();
        assert_eq!(d.data_size, -1);
        assert_eq!(
            d.kvp.get("destRescName").map(String::as_str),
            Some("demoResc")
        );
        assert_eq!(d.kvp.get("forceFlag").map(String::as_str), Some(""));
    }

    #[test]
    fn gen_query_inp_xml() {
        let xml = "<GenQueryInp_PI><maxRows>500</maxRows><continueInx>0</continueInx><partialStartIndex>0</partialStartIndex>\
            <options>0</options><KeyValPair_PI><ssLen>0</ssLen></KeyValPair_PI>\
            <InxIvalPair_PI><iiLen>2</iiLen><inx>501</inx><inx>403</inx><ivalue>1</ivalue><ivalue>1</ivalue></InxIvalPair_PI>\
            <InxValPair_PI><isLen>1</isLen><inx>501</inx><svalue>= '/z/home'</svalue></InxValPair_PI></GenQueryInp_PI>";
        let q = GenQueryInp::decode(&xml_conn(), xml, &[]).unwrap();
        assert_eq!(q.max_rows, 500);
        assert_eq!(q.selects, vec![(501, 1), (403, 1)]);
        assert_eq!(q.conditions, vec![(501, "= '/z/home'".to_string())]);
    }

    #[test]
    fn exec_my_rule_inp_both_protocols() {
        // What irule -F sends: rule text, RHostAddr, empty KeyValPair, outParamDesc,
        // and one STR_PI input parameter.
        let mut b = NativeBuf::new();
        b.put_cstr("@external rule { main() }");
        b.put_cstr("");
        b.put_cstr("");
        b.put_i32(0);
        b.put_i32(0);
        b.put_i32(0); // KeyValPair_PI.ssLen
        b.put_null_ptr();
        b.put_null_ptr();
        b.put_cstr("ruleExecOut");
        b.put_i32(1); // paramLen
        b.put_i32(0); // oprType
        b.put_cstr("*x");
        b.put_cstr("STR_PI");
        b.put_cstr("\"abc\"");
        b.put_null_ptr(); // inpOutBuf
        let r = ExecMyRuleInp::decode(&native_conn(), "", &b.into_bytes()).unwrap();
        assert_eq!(r.rule, "@external rule { main() }");
        assert_eq!(r.params, vec![("*x".to_string(), "\"abc\"".to_string())]);

        let xml = "<ExecMyRuleInp_PI><myRule>main { *a &gt; 1 }</myRule><RHostAddr_PI><hostAddr></hostAddr>\
            <rodsZone></rodsZone><port>0</port><dummyInt>0</dummyInt></RHostAddr_PI>\
            <KeyValPair_PI><ssLen>0</ssLen></KeyValPair_PI><outParamDesc>ruleExecOut</outParamDesc>\
            <MsParamArray_PI><paramLen>2</paramLen><oprType>0</oprType>\
            <MsParam_PI><label>*x</label><type>STR_PI</type><STR_PI><myStr>abc</myStr></STR_PI></MsParam_PI>\
            <MsParam_PI><label>ruleExecOut</label><type>STR_PI</type><STR_PI><myStr>no</myStr></STR_PI></MsParam_PI>\
            <MsParam_PI><label>*n</label><type>INT_PI</type><INT_PI><myInt>7</myInt></INT_PI></MsParam_PI>\
            </MsParamArray_PI></ExecMyRuleInp_PI>";
        let r = ExecMyRuleInp::decode(&xml_conn(), xml, &[]).unwrap();
        assert_eq!(r.rule, "main { *a > 1 }");
        assert_eq!(
            r.params,
            vec![
                ("*x".to_string(), "abc".to_string()),
                ("*n".to_string(), "7".to_string())
            ]
        );
    }

    #[test]
    fn mod_avu_inp_native_null_pointers() {
        let mut b = NativeBuf::new();
        for a in ["add", "-C", "/z/home/u", "a", "v"] {
            b.put_cstr(a);
        }
        for _ in 5..10 {
            b.put_null_ptr();
        }
        let ModAvuInp(args) = ModAvuInp::decode(&native_conn(), "", &b.into_bytes()).unwrap();
        assert_eq!(&args[..5], &["add", "-C", "/z/home/u", "a", "v"]);
        assert!(args[5..].iter().all(String::is_empty));
    }

    #[test]
    fn general_admin_inp_both_protocols() {
        let native = b"add\0resource\0node2Resc\0unixfilesystem\0node2.cluster:/var/lib/irods-ng/vault\0\0\0\0\0\0";
        let GeneralAdminInp(args) = GeneralAdminInp::decode(&native_conn(), "", native).unwrap();
        assert_eq!(
            &args[..5],
            &[
                "add",
                "resource",
                "node2Resc",
                "unixfilesystem",
                "node2.cluster:/var/lib/irods-ng/vault"
            ]
        );

        let xml = "<generalAdminInp_PI><arg0>add</arg0><arg1>resource</arg1><arg2>replResc</arg2><arg3>replication</arg3><arg4></arg4><arg5></arg5></generalAdminInp_PI>";
        let GeneralAdminInp(args) = GeneralAdminInp::decode(&xml_conn(), xml, &[]).unwrap();
        assert_eq!(&args[..4], &["add", "resource", "replResc", "replication"]);
    }

    #[test]
    fn mod_data_obj_meta_takes_the_trailing_keywords() {
        let xml = "<ModDataObjMeta_PI><DataObjInfo_PI><objPath>/z/a</objPath><KeyValPair_PI><ssLen>1</ssLen>\
            <keyWord>x</keyWord><svalue>1</svalue></KeyValPair_PI></DataObjInfo_PI>\
            <KeyValPair_PI><ssLen>1</ssLen><keyWord>dataType</keyWord><svalue>text</svalue></KeyValPair_PI></ModDataObjMeta_PI>";
        let m = ModDataObjMetaInp::decode(&xml_conn(), xml, &[]).unwrap();
        assert_eq!(m.path, "/z/a");
        assert_eq!(m.kvp.len(), 1);
        assert_eq!(m.kvp["dataType"], "text");
    }

    #[test]
    fn parses_mod_data_obj_meta_native() {
        const N: &[u8] = b"%@#ANULLSTR$%\0";
        let mut raw = b"/z/home/u/s.txt\0".to_vec();
        raw.extend([0u8; 66]);
        raw.extend(N);
        raw.extend([0u8; 12]);
        raw.extend(N);
        raw.extend(N);
        raw.push(0);
        raw.extend(N);
        raw.extend([0u8; 8]);
        raw.extend(1i32.to_be_bytes());
        raw.extend(b"dataType\0text\0");
        let (path, kvp) = parse_mod_data_obj_meta_native(&raw);
        assert_eq!(path, "/z/home/u/s.txt");
        assert_eq!(kvp.get("dataType").map(String::as_str), Some("text"));
        // As sent by iCommands 5.1 `isysmeta mod <obj> datatype text`.
        let real = hex::decode("2f74656d705a6f6e652f686f6d652f726f64732f732e74787400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000254023414e554c4c535452242500000000000000000000000000254023414e554c4c535452242500254023414e554c4c53545224250000254023414e554c4c535452242500000000000000000000000000016461746154797065007465787400").unwrap();
        let (path, kvp) = parse_mod_data_obj_meta_native(&real);
        assert_eq!(path, "/tempZone/home/rods/s.txt");
        assert_eq!(kvp.get("dataType").map(String::as_str), Some("text"));
    }

    #[test]
    fn gen_query_out_pads_native_and_escapes_xml() {
        let rows = vec![vec!["a<b".to_string()], vec!["cd".to_string()]];
        let out = GenQueryOut {
            cols: &[501],
            rows: &rows,
            continue_inx: 0,
            total_row_count: 2,
        };
        let xml = out.xml();
        assert!(xml.contains("<reslen>4</reslen>"));
        assert!(xml.contains("<value>a&lt;b</value>"));
        let mut b = NativeBuf::new();
        NO_ROWS.native(&mut b);
        // Four ints, then 50 empty slots of two ints and a NULL pointer string each.
        let null = crate::irods_native::NULL_PTR_PACK_STR.len() + 1;
        assert_eq!(b.into_bytes().len(), 16 + MAX_SQL_ATTR * (8 + null));
    }
}
