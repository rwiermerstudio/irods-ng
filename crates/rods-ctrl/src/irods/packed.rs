//! The packed structs the data-object APIs take, decoded from either protocol: binary
//! `NATIVE_PROT` or `XML_PROT`. Handlers call `decode` and never branch on the protocol.

use crate::irods_native::{parse_data_obj_inp_native, NativeReader};
pub(super) use crate::irods_native::{DataObjInp, OpenedDataObjInp};
use crate::irods_wire::{xml_all_tags, xml_kvp, xml_tag};

use super::{ConnState, IrodsError, SYS_INTERNAL_ERR};

/// A request body in the connection's protocol.
pub(super) trait Decode: Sized {
    fn decode(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<Self, IrodsError>;
}

fn num<T: std::str::FromStr>(xml: &str, tag: &str, default: T) -> T {
    xml_tag(xml, tag).and_then(|s| s.parse().ok()).unwrap_or(default)
}

/// `DataObjInp_PI`.
impl Decode for DataObjInp {
    fn decode(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<Self, IrodsError> {
        if conn.native_prot {
            return Ok(parse_data_obj_inp_native(&mut NativeReader::new(raw)));
        }
        Ok(DataObjInp {
            obj_path: xml_tag(xml, "objPath").unwrap_or_default(),
            create_mode: num(xml, "createMode", 0),
            open_flags: num(xml, "openFlags", 0),
            offset: num(xml, "offset", 0),
            data_size: num(xml, "dataSize", 0),
            num_threads: num(xml, "numThreads", 0),
            opr_type: num(xml, "oprType", 0),
            kvp: xml_kvp(xml),
        })
    }
}

/// `DataObjCopyInp_PI` (two `DataObjInp_PI`), as DATA_OBJ_COPY and DATA_OBJ_RENAME take it:
/// the source and destination paths.
pub(super) struct DataObjCopyInp {
    pub src: String,
    pub dst: String,
}

impl Decode for DataObjCopyInp {
    fn decode(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<Self, IrodsError> {
        if conn.native_prot {
            let mut r = NativeReader::new(raw);
            let src = parse_data_obj_inp_native(&mut r).obj_path;
            let dst = parse_data_obj_inp_native(&mut r).obj_path;
            return Ok(DataObjCopyInp { src, dst });
        }
        let mut paths = xml_all_tags(xml, "objPath").into_iter();
        match (paths.next(), paths.next()) {
            (Some(src), Some(dst)) => Ok(DataObjCopyInp { src, dst }),
            _ => Err(IrodsError::code(SYS_INTERNAL_ERR)),
        }
    }
}

/// `OpenedDataObjInp_PI`. A missing XML `l1descInx` is -1 (no such descriptor).
impl Decode for OpenedDataObjInp {
    fn decode(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<Self, IrodsError> {
        if conn.native_prot {
            let mut r = NativeReader::new(raw);
            return Ok(OpenedDataObjInp {
                l1desc_inx: r.get_i32().unwrap_or(-1),
                len: r.get_i32().unwrap_or(0),
                whence: r.get_i32().unwrap_or(0),
                opr_type: r.get_i32().unwrap_or(0),
                offset: r.get_i64().unwrap_or(0),
                bytes_written: r.get_i64().unwrap_or(0),
            });
        }
        Ok(OpenedDataObjInp {
            l1desc_inx: num(xml, "l1descInx", -1),
            len: num(xml, "len", 0),
            whence: num(xml, "whence", 0),
            opr_type: num(xml, "oprType", 0),
            offset: num(xml, "offset", 0),
            bytes_written: num(xml, "bytesWritten", 0),
        })
    }
}
