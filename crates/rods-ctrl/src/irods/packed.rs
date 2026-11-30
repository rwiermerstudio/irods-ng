//! The packed structs the data-object APIs take, decoded from either protocol: binary
//! `NATIVE_PROT` or `XML_PROT`. Handlers call `decode` and never branch on the protocol.

use crate::irods_native::{parse_data_obj_inp_native, NativeReader};
pub(super) use crate::irods_native::{DataObjInp, OpenedDataObjInp};
use crate::irods_wire::{xml_all_tags, xml_kvp, xml_tag};

use super::{ConnState, IrodsError, CAT_INVALID_ARGUMENT};

/// A request body in the connection's protocol.
pub(super) trait Decode: Sized {
    fn decode(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<Self, IrodsError>;
}

fn malformed(what: &str) -> IrodsError {
    IrodsError::new(CAT_INVALID_ARGUMENT, format!("malformed {what}"))
}

/// A numeric field; a missing or unparsable one is an error, not a default.
fn num<T: std::str::FromStr>(xml: &str, tag: &str) -> Result<T, IrodsError> {
    xml_tag(xml, tag).and_then(|s| s.trim().parse().ok()).ok_or_else(|| malformed(tag))
}

fn text(xml: &str, tag: &str) -> Result<String, IrodsError> {
    xml_tag(xml, tag).ok_or_else(|| malformed(tag))
}

/// `DataObjInp_PI`.
impl Decode for DataObjInp {
    fn decode(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<Self, IrodsError> {
        if conn.native_prot {
            return parse_data_obj_inp_native(&mut NativeReader::new(raw)).ok_or_else(|| malformed("DataObjInp_PI"));
        }
        Ok(DataObjInp {
            obj_path: text(xml, "objPath")?,
            create_mode: num(xml, "createMode")?,
            open_flags: num(xml, "openFlags")?,
            offset: num(xml, "offset")?,
            data_size: num(xml, "dataSize")?,
            num_threads: num(xml, "numThreads")?,
            opr_type: num(xml, "oprType")?,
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
            let mut path = || parse_data_obj_inp_native(&mut r).map(|d| d.obj_path).ok_or_else(|| malformed("DataObjCopyInp_PI"));
            let src = path()?;
            let dst = path()?;
            return Ok(DataObjCopyInp { src, dst });
        }
        let mut paths = xml_all_tags(xml, "objPath").into_iter();
        match (paths.next(), paths.next()) {
            (Some(src), Some(dst)) => Ok(DataObjCopyInp { src, dst }),
            _ => Err(malformed("DataObjCopyInp_PI")),
        }
    }
}

/// `OpenedDataObjInp_PI`.
impl Decode for OpenedDataObjInp {
    fn decode(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<Self, IrodsError> {
        if conn.native_prot {
            let mut r = NativeReader::new(raw);
            let mut f = || -> Option<OpenedDataObjInp> {
                Some(OpenedDataObjInp {
                    l1desc_inx: r.get_i32()?,
                    len: r.get_i32()?,
                    whence: r.get_i32()?,
                    opr_type: r.get_i32()?,
                    offset: r.get_i64()?,
                    bytes_written: r.get_i64()?,
                })
            };
            return f().ok_or_else(|| malformed("OpenedDataObjInp_PI"));
        }
        Ok(OpenedDataObjInp {
            l1desc_inx: num(xml, "l1descInx")?,
            len: num(xml, "len")?,
            whence: num(xml, "whence")?,
            opr_type: num(xml, "oprType")?,
            offset: num(xml, "offset")?,
            bytes_written: num(xml, "bytesWritten")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENED: &str = "<OpenedDataObjInp_PI><l1descInx>3</l1descInx><len>10</len><whence>0</whence>\
        <oprType>0</oprType><offset>5</offset><bytesWritten>0</bytesWritten></OpenedDataObjInp_PI>";

    #[test]
    fn opened_data_obj_inp_xml() {
        let conn = ConnState::new("tempZone", None);
        let d = OpenedDataObjInp::decode(&conn, OPENED, &[]).unwrap();
        assert_eq!((d.l1desc_inx, d.len, d.offset), (3, 10, 5));
    }

    #[test]
    fn malformed_fields_are_errors_not_defaults() {
        let conn = ConnState::new("tempZone", None);
        let bad = OPENED.replace("<len>10</len>", "<len>ten</len>");
        assert_eq!(OpenedDataObjInp::decode(&conn, &bad, &[]).err().unwrap().code, CAT_INVALID_ARGUMENT);
        let missing = OPENED.replace("<offset>5</offset>", "");
        assert_eq!(OpenedDataObjInp::decode(&conn, &missing, &[]).err().unwrap().code, CAT_INVALID_ARGUMENT);
        let no_path = "<DataObjInp_PI><createMode>0</createMode></DataObjInp_PI>";
        assert_eq!(DataObjInp::decode(&conn, no_path, &[]).err().unwrap().code, CAT_INVALID_ARGUMENT);

        let mut native = ConnState::new("tempZone", None);
        native.native_prot = true;
        // objPath, then the body ends before createMode.
        assert_eq!(DataObjInp::decode(&native, "", b"/z/a\0\0\0").err().unwrap().code, CAT_INVALID_ARGUMENT);
        assert_eq!(OpenedDataObjInp::decode(&native, "", &[0, 0, 0, 3]).err().unwrap().code, CAT_INVALID_ARGUMENT);
    }
}
