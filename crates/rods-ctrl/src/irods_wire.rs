//! Native iRODS XML/TCP wire framing and TLS stream upgrade helpers.
//! Compatible with python-irodsclient (PRC), DavRODS, and iCommands.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{anyhow, bail, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

/// Bidirectional stream that starts as plain TCP and can upgrade in-place to TLS
/// upon receiving `SSL_START_AN` (1100), and downgrade on `SSL_END_AN` (1101).
pub enum IrodsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl IrodsStream {
    pub async fn upgrade_tls(self, acceptor: &TlsAcceptor) -> Result<Self> {
        match self {
            IrodsStream::Plain(tcp) => {
                let tls = acceptor.accept(tcp).await?;
                Ok(IrodsStream::Tls(Box::new(tls)))
            }
            tls @ IrodsStream::Tls(_) => Ok(tls),
        }
    }

    pub async fn downgrade_tls(self) -> Result<Self> {
        match self {
            IrodsStream::Tls(mut tls) => {
                let _ = tls.shutdown().await;
                let (tcp, _server_conn) = tls.into_inner();
                Ok(IrodsStream::Plain(tcp))
            }
            plain @ IrodsStream::Plain(_) => Ok(plain),
        }
    }
}

impl AsyncRead for IrodsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            IrodsStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            IrodsStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for IrodsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            IrodsStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            IrodsStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            IrodsStream::Plain(s) => Pin::new(s).poll_flush(cx),
            IrodsStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            IrodsStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            IrodsStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct IrodsMsg {
    pub msg_type: String,
    pub int_info: i32,
    pub main_msg: String,
    pub main_bytes: Vec<u8>,
    pub error_msg: String,
    pub bs: Vec<u8>,
}

pub fn load_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert_file = std::fs::File::open(cert_path)?;
    let mut cert_reader = std::io::BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        bail!("no certificates found in {cert_path}");
    }

    let key_file = std::fs::File::open(key_path)?;
    let mut key_reader = std::io::BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow!("no private key found in {key_path}"))?;

    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Strict wire frame caps to prevent unauthenticated OOM DoS via forged MsgHeader_PI lengths.
pub const MAX_HEADER_LEN: usize = 64 * 1024;
pub const MAX_MAIN_MSG_LEN: usize = 16 * 1024 * 1024;
pub const MAX_ERROR_LEN: usize = 1024 * 1024;
pub const MAX_BS_LEN: usize = 64 * 1024 * 1024;

pub async fn read_msg<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<IrodsMsg>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let header_len = u32::from_be_bytes(len_buf) as usize;
    if header_len == 0 || header_len > MAX_HEADER_LEN {
        bail!("invalid iRODS header_len: {header_len} (max {MAX_HEADER_LEN})");
    }
    let mut header_bytes = vec![0u8; header_len];
    stream.read_exact(&mut header_bytes).await?;
    let header_xml = String::from_utf8_lossy(&header_bytes);

    let msg_type = xml_tag(&header_xml, "type").unwrap_or_default();
    let msg_len: usize = xml_tag(&header_xml, "msgLen")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let error_len: usize = xml_tag(&header_xml, "errorLen")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let bs_len: usize = xml_tag(&header_xml, "bsLen")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let int_info: i32 = xml_tag(&header_xml, "intInfo")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    if msg_len > MAX_MAIN_MSG_LEN {
        bail!("iRODS msgLen {msg_len} exceeds max {MAX_MAIN_MSG_LEN}");
    }
    if error_len > MAX_ERROR_LEN {
        bail!("iRODS errorLen {error_len} exceeds max {MAX_ERROR_LEN}");
    }
    if bs_len > MAX_BS_LEN {
        bail!("iRODS bsLen {bs_len} exceeds max {MAX_BS_LEN}");
    }

    let main_bytes = if msg_len > 0 {
        let mut buf = vec![0u8; msg_len];
        stream.read_exact(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };
    let main_msg = String::from_utf8_lossy(&main_bytes).into_owned();

    let error_msg = if error_len > 0 {
        let mut buf = vec![0u8; error_len];
        stream.read_exact(&mut buf).await?;
        String::from_utf8_lossy(&buf).into_owned()
    } else {
        String::new()
    };

    let bs = if bs_len > 0 {
        let mut buf = vec![0u8; bs_len];
        stream.read_exact(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(IrodsMsg {
        msg_type,
        int_info,
        main_msg,
        main_bytes,
        error_msg,
        bs,
    }))
}

pub async fn write_msg<S: AsyncWrite + Unpin>(
    stream: &mut S,
    msg_type: &str,
    int_info: i32,
    main_msg: &str,
    error_msg: &str,
    bs: &[u8],
) -> Result<()> {
    write_msg_bytes(stream, msg_type, int_info, main_msg.as_bytes(), error_msg.as_bytes(), bs).await
}

pub async fn write_msg_bytes<S: AsyncWrite + Unpin>(
    stream: &mut S,
    msg_type: &str,
    int_info: i32,
    main_bytes: &[u8],
    error_bytes: &[u8],
    bs: &[u8],
) -> Result<()> {
    let header = format!(
        "<MsgHeader_PI>\n<type>{}</type>\n<msgLen>{}</msgLen>\n<errorLen>{}</errorLen>\n<bsLen>{}</bsLen>\n<intInfo>{}</intInfo>\n</MsgHeader_PI>\n",
        xml_escape(msg_type),
        main_bytes.len(),
        error_bytes.len(),
        bs.len(),
        int_info
    );
    let header_bytes = header.as_bytes();
    let len_bytes = (header_bytes.len() as u32).to_be_bytes();
    stream.write_all(&len_bytes).await?;
    stream.write_all(header_bytes).await?;
    if !main_bytes.is_empty() {
        stream.write_all(main_bytes).await?;
    }
    if !error_bytes.is_empty() {
        stream.write_all(error_bytes).await?;
    }
    if !bs.is_empty() {
        stream.write_all(bs).await?;
    }
    stream.flush().await?;
    Ok(())
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#96;", "`")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Extract the text content of the first occurrence of `<tag>...</tag>`.
pub fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut in_tag = false;
    let mut content = String::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if e.name().as_ref() == tag.as_bytes() => {
                in_tag = true;
                content.clear();
            }
            Ok(Event::End(e)) if in_tag && e.name().as_ref() == tag.as_bytes() => {
                return Some(xml_unescape(&content));
            }
            Ok(Event::Empty(e)) if e.name().as_ref() == tag.as_bytes() => {
                return Some(String::new());
            }
            Ok(Event::Text(e)) if in_tag => {
                if let Ok(t) = e.unescape() {
                    content.push_str(&t);
                } else {
                    content.push_str(&String::from_utf8_lossy(e.as_ref()));
                }
            }
            Ok(Event::CData(e)) if in_tag => {
                content.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }
}

/// Extract all occurrences of `<tag>...</tag>` text values in order.
pub fn xml_all_tags(xml: &str, tag: &str) -> Vec<String> {
    let mut reader = Reader::from_str(xml);
    let mut in_tag = false;
    let mut content = String::new();
    let mut out = Vec::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if e.name().as_ref() == tag.as_bytes() => {
                in_tag = true;
                content.clear();
            }
            Ok(Event::End(e)) if in_tag && e.name().as_ref() == tag.as_bytes() => {
                in_tag = false;
                out.push(xml_unescape(&content));
            }
            Ok(Event::Empty(e)) if e.name().as_ref() == tag.as_bytes() => {
                out.push(String::new());
            }
            Ok(Event::Text(e)) if in_tag => {
                if let Ok(t) = e.unescape() {
                    content.push_str(&t);
                } else {
                    content.push_str(&String::from_utf8_lossy(e.as_ref()));
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

/// Extract a `<KeyValPair_PI>` block into a HashMap.
pub fn xml_kvp(xml: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(start) = xml.find("<KeyValPair_PI>") else {
        return map;
    };
    let rest = &xml[start..];
    let end = rest.find("</KeyValPair_PI>").map(|i| i + 16).unwrap_or(rest.len());
    let slice = &rest[..end];
    let keys = xml_all_tags(slice, "keyWord");
    let vals = xml_all_tags(slice, "svalue");
    for (k, v) in keys.into_iter().zip(vals) {
        map.insert(k, v);
    }
    map
}

/// Extract `<InxIvalPair_PI>` as `Vec<(i32, i32)>`.
pub fn xml_inx_ival_pair(xml: &str) -> Vec<(i32, i32)> {
    let Some(start) = xml.find("<InxIvalPair_PI>") else {
        return Vec::new();
    };
    let rest = &xml[start..];
    let end = rest
        .find("</InxIvalPair_PI>")
        .map(|i| i + 17)
        .unwrap_or(rest.len());
    let slice = &rest[..end];
    let inxs: Vec<i32> = xml_all_tags(slice, "inx")
        .into_iter()
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let vals: Vec<i32> = xml_all_tags(slice, "ivalue")
        .into_iter()
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    inxs.into_iter().zip(vals.into_iter()).collect()
}

/// Extract `<InxValPair_PI>` as `Vec<(i32, String)>`.
pub fn xml_inx_val_pair(xml: &str) -> Vec<(i32, String)> {
    let Some(start) = xml.find("<InxValPair_PI>") else {
        return Vec::new();
    };
    let rest = &xml[start..];
    let end = rest
        .find("</InxValPair_PI>")
        .map(|i| i + 16)
        .unwrap_or(rest.len());
    let slice = &rest[..end];
    let inxs: Vec<i32> = xml_all_tags(slice, "inx")
        .into_iter()
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let vals = xml_all_tags(slice, "svalue");
    inxs.into_iter().zip(vals.into_iter()).collect()
}

/// Build an iRODS `RError_PI` error payload.
pub fn build_rerror_xml(status: i32, msg: &str) -> String {
    format!(
        "<RError_PI>\n<count>1</count>\n<RErrMsg_PI>\n<status>{status}</status>\n<msg>{}</msg>\n</RErrMsg_PI>\n</RError_PI>\n",
        xml_escape(msg)
    )
}
