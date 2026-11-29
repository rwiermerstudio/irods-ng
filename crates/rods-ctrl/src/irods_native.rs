//! iRODS NATIVE_PROT (irodsProt = 0) binary packStruct encoder & decoder.
//! Used by C libirods_client (DavRODS and upstream C iCommands).
//!
//! Wire format:
//! - int / uint: 4-byte big-endian
//! - double / i64: 8-byte big-endian
//! - string (char* / char[N]): UTF-8 bytes + NUL terminator ('\0')
//! - nullable struct pointer: 4-byte big-endian 0 when NULL

use std::collections::HashMap;

pub const NULL_PTR_PACK_STR: &str = "%@#ANULLSTR$%";

pub struct NativeBuf {
    data: Vec<u8>,
}

impl NativeBuf {
    pub fn new() -> Self {
        Self { data: Vec::with_capacity(256) }
    }

    pub fn put_i32(&mut self, v: i32) {
        self.data.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_u32(&mut self, v: u32) {
        self.data.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_i64(&mut self, v: i64) {
        self.data.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_cstr(&mut self, s: &str) {
        self.data.extend_from_slice(s.as_bytes());
        self.data.push(0);
    }

    pub fn put_null_ptr(&mut self) {
        self.put_cstr(NULL_PTR_PACK_STR);
    }

    pub fn put_empty_spec_coll(&mut self) {
        self.put_i32(0); // collClass
        self.put_i32(0); // type
        self.put_cstr(""); // collection
        self.put_cstr(""); // objPath
        self.put_cstr(""); // resource
        self.put_cstr(""); // rescHier
        self.put_cstr(""); // phyPath
        self.put_cstr(""); // cacheDir
        self.put_i32(0); // cacheDirty
        self.put_i32(0); // replNum
    }

    pub fn put_bytes(&mut self, b: &[u8]) {
        self.data.extend_from_slice(b);
    }

    /// `BinBytesBuf_PI` (`int buflen; char *buf(buflen);`); an empty buffer packs a NULL `buf`.
    pub fn put_bin_bytes_buf(&mut self, b: &[u8]) {
        self.put_i32(b.len() as i32);
        if b.is_empty() {
            self.put_null_ptr();
        } else {
            self.put_bytes(b);
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }
}

pub struct NativeReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> NativeReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn get_i32(&mut self) -> Option<i32> {
        if self.pos + 4 > self.data.len() {
            return None;
        }
        let v = i32::from_be_bytes(self.data[self.pos..self.pos + 4].try_into().ok()?);
        self.pos += 4;
        Some(v)
    }

    pub fn get_i64(&mut self) -> Option<i64> {
        if self.pos + 8 > self.data.len() {
            return None;
        }
        let v = i64::from_be_bytes(self.data[self.pos..self.pos + 8].try_into().ok()?);
        self.pos += 8;
        Some(v)
    }

    pub fn get_cstr(&mut self) -> Option<String> {
        if self.pos >= self.data.len() {
            return None;
        }
        let rest = &self.data[self.pos..];
        let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let s = String::from_utf8_lossy(&rest[..nul]).into_owned();
        self.pos += (nul + 1).min(rest.len());
        Some(s)
    }

    /// A `str *` field: the NULL pointer marker reads as an empty string.
    pub fn get_str_ptr(&mut self) -> String {
        let s = self.get_cstr().unwrap_or_default();
        if s == NULL_PTR_PACK_STR {
            String::new()
        } else {
            s
        }
    }

    /// True when the next field is a NULL pointer (`%@#ANULLSTR$%`); consumes it.
    pub fn take_null_ptr(&mut self) -> bool {
        self.skip_null_ptr_if_present()
    }

    pub fn get_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.pos + n > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Some(slice)
    }

    pub fn skip_opt_spec_coll(&mut self) {
        let null_bytes = NULL_PTR_PACK_STR.as_bytes();
        if self.data.get(self.pos..).is_some_and(|rest| rest.starts_with(null_bytes)) {
            let _ = self.get_cstr();
            return;
        }
        // Non-null SpecColl_PI: 2 ints, 6 strings, 2 ints
        let _ = self.get_i32();
        let _ = self.get_i32();
        for _ in 0..6 {
            let _ = self.get_cstr();
        }
        let _ = self.get_i32();
        let _ = self.get_i32();
    }

    pub fn skip_null_ptr_if_present(&mut self) -> bool {
        let null_bytes = NULL_PTR_PACK_STR.as_bytes();
        if self.data.get(self.pos..).is_some_and(|rest| rest.starts_with(null_bytes)) {
            let _ = self.get_cstr();
            return true;
        }
        false
    }

    pub fn get_kvp(&mut self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let len = self.get_i32().unwrap_or(0).clamp(0, 4096) as usize;
        if len == 0 {
            self.skip_null_ptr_if_present();
            self.skip_null_ptr_if_present();
            return map;
        }
        let mut keys = Vec::with_capacity(len);
        for _ in 0..len {
            keys.push(self.get_cstr().unwrap_or_default());
        }
        for k in keys {
            let v = self.get_cstr().unwrap_or_default();
            map.insert(k, v);
        }
        map
    }

    pub fn get_inx_ival_pair(&mut self) -> Vec<(i32, i32)> {
        let len = self.get_i32().unwrap_or(0).clamp(0, 4096) as usize;
        if len == 0 {
            self.skip_null_ptr_if_present();
            self.skip_null_ptr_if_present();
            return Vec::new();
        }
        let mut inxs = Vec::with_capacity(len);
        for _ in 0..len {
            inxs.push(self.get_i32().unwrap_or(0));
        }
        let mut out = Vec::with_capacity(len);
        for inx in inxs {
            out.push((inx, self.get_i32().unwrap_or(0)));
        }
        out
    }

    pub fn get_inx_val_pair(&mut self) -> Vec<(i32, String)> {
        let len = self.get_i32().unwrap_or(0).clamp(0, 4096) as usize;
        if len == 0 {
            self.skip_null_ptr_if_present();
            self.skip_null_ptr_if_present();
            return Vec::new();
        }
        let mut inxs = Vec::with_capacity(len);
        for _ in 0..len {
            inxs.push(self.get_i32().unwrap_or(0));
        }
        let mut out = Vec::with_capacity(len);
        for inx in inxs {
            out.push((inx, self.get_cstr().unwrap_or_default()));
        }
        out
    }
}

/// Parsed fields of DataObjInp_PI (works for both XML and NATIVE_PROT).
#[derive(Debug, Default)]
#[allow(dead_code)]
pub struct DataObjInp {
    pub obj_path: String,
    pub create_mode: i32,
    pub open_flags: i32,
    pub offset: i64,
    pub data_size: i64,
    pub num_threads: i32,
    pub opr_type: i32,
    pub kvp: HashMap<String, String>,
}

pub fn parse_data_obj_inp_native(r: &mut NativeReader<'_>) -> DataObjInp {
    let obj_path = r.get_cstr().unwrap_or_default();
    let create_mode = r.get_i32().unwrap_or(0);
    let open_flags = r.get_i32().unwrap_or(0);
    let offset = r.get_i64().unwrap_or(0);
    let data_size = r.get_i64().unwrap_or(0);
    let num_threads = r.get_i32().unwrap_or(0);
    let opr_type = r.get_i32().unwrap_or(0);
    r.skip_opt_spec_coll();
    let kvp = r.get_kvp();
    DataObjInp {
        obj_path,
        create_mode,
        open_flags,
        offset,
        data_size,
        num_threads,
        opr_type,
        kvp,
    }
}

/// Parsed fields of OpenedDataObjInp_PI.
#[derive(Debug, Default)]
#[allow(dead_code)]
pub struct OpenedDataObjInp {
    pub l1desc_inx: i32,
    pub len: i32,
    pub whence: i32,
    pub opr_type: i32,
    pub offset: i64,
    pub bytes_written: i64,
}

pub fn parse_opened_data_obj_inp_native(data: &[u8]) -> OpenedDataObjInp {
    let mut r = NativeReader::new(data);
    OpenedDataObjInp {
        l1desc_inx: r.get_i32().unwrap_or(-1),
        len: r.get_i32().unwrap_or(0),
        whence: r.get_i32().unwrap_or(0),
        opr_type: r.get_i32().unwrap_or(0),
        offset: r.get_i64().unwrap_or(0),
        bytes_written: r.get_i64().unwrap_or(0),
    }
}
