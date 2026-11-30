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
///
/// It also remembers the status of the last `RODS_API_REPLY` written, so the dispatch loop
/// knows whether a handler has answered and with what (audit outcome, error replies).
pub struct IrodsStream {
    io: StreamIo,
    last_reply: Option<i32>,
}

enum StreamIo {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl IrodsStream {
    pub fn plain(tcp: TcpStream) -> Self {
        Self {
            io: StreamIo::Plain(tcp),
            last_reply: None,
        }
    }

    pub async fn upgrade_tls(self, acceptor: &TlsAcceptor) -> Result<Self> {
        let io = match self.io {
            StreamIo::Plain(tcp) => {
                let tls = acceptor.accept(tcp).await?;
                StreamIo::Tls(Box::new(tls))
            }
            tls @ StreamIo::Tls(_) => tls,
        };
        Ok(Self {
            io,
            last_reply: self.last_reply,
        })
    }

    pub async fn downgrade_tls(self) -> Result<Self> {
        let io = match self.io {
            StreamIo::Tls(mut tls) => {
                // The client's two-phase SSL_shutdown waits for our close_notify. Send it
                // without TlsStream::shutdown, which would also half-close the TCP socket
                // that the connection continues on in plain text.
                tls.get_mut().1.send_close_notify();
                let _ = tls.flush().await;
                let (mut tcp, _server_conn) = tls.into_inner();
                discard_tls_close_notify(&mut tcp).await;
                StreamIo::Plain(tcp)
            }
            plain @ StreamIo::Plain(_) => plain,
        };
        Ok(Self {
            io,
            last_reply: self.last_reply,
        })
    }

    /// Status (`intInfo`) of the last `RODS_API_REPLY` written since the previous call.
    pub fn take_last_reply(&mut self) -> Option<i32> {
        self.last_reply.take()
    }
}

/// A stream iRODS frames are written to. `IrodsStream` records the reply status; other
/// writers (tests) ignore it.
pub trait FrameSink: AsyncWrite + Unpin {
    fn note_frame(&mut self, _msg_type: &str, _int_info: i32) {}
}

impl FrameSink for IrodsStream {
    fn note_frame(&mut self, msg_type: &str, int_info: i32) {
        if msg_type == "RODS_API_REPLY" {
            self.last_reply = Some(int_info);
        }
    }
}

/// After SSL_END the iRODS client sends its TLS close_notify (in TLS 1.3 an encrypted
/// application-data record) and then continues in plain text. Drop such records from the
/// socket so the next read sees the plain iRODS header. Plain iRODS messages start with
/// a big-endian header length, whose first byte is 0, so they are never mistaken for a
/// record (content types 0x15 alert, 0x17 application data).
async fn discard_tls_close_notify(tcp: &mut TcpStream) {
    loop {
        let mut hdr = [0u8; 5];
        let peeked =
            tokio::time::timeout(std::time::Duration::from_millis(500), tcp.peek(&mut hdr)).await;
        let Ok(Ok(n)) = peeked else { return };
        if n < 3 || !matches!(hdr[0], 0x15 | 0x17) || hdr[1] != 0x03 {
            return;
        }
        if n < 5 {
            // Header split across segments: wait for the rest.
            let mut full = [0u8; 5];
            if tokio::time::timeout(
                std::time::Duration::from_millis(500),
                tcp.read_exact(&mut full),
            )
            .await
            .is_err()
            {
                return;
            }
            hdr = full;
        } else if tcp.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        if tcp.read_exact(&mut body).await.is_err() {
            return;
        }
    }
}

impl AsyncRead for IrodsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            StreamIo::Plain(s) => Pin::new(s).poll_read(cx, buf),
            StreamIo::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for IrodsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().io {
            StreamIo::Plain(s) => Pin::new(s).poll_write(cx, buf),
            StreamIo::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            StreamIo::Plain(s) => Pin::new(s).poll_flush(cx),
            StreamIo::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            StreamIo::Plain(s) => Pin::new(s).poll_shutdown(cx),
            StreamIo::Tls(s) => Pin::new(s).poll_shutdown(cx),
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
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| anyhow!("open cert {cert_path}: {e}"))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("parse cert {cert_path}: {e}"))?;
    if certs.is_empty() {
        bail!("no certificates found in {cert_path}");
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| anyhow!("load private key {key_path}: {e}"))?;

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

pub async fn write_msg<S: FrameSink>(
    stream: &mut S,
    msg_type: &str,
    int_info: i32,
    main_msg: &str,
    error_msg: &str,
    bs: &[u8],
) -> Result<()> {
    write_msg_bytes(
        stream,
        msg_type,
        int_info,
        main_msg.as_bytes(),
        error_msg.as_bytes(),
        bs,
    )
    .await
}

pub async fn write_msg_bytes<S: FrameSink>(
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
    // Send the frame in as few writes as possible: each separate write is its own syscall and,
    // under TLS, its own record and TCP segment. Small byte streams (e.g. a 4 KiB data object
    // read) are copied into the same buffer; large ones are written straight from the caller's
    // slice to avoid a copy.
    let inline_bs = bs.len() <= COALESCE_BS_MAX;
    let mut frame = Vec::with_capacity(
        4 + header_bytes.len()
            + main_bytes.len()
            + error_bytes.len()
            + if inline_bs { bs.len() } else { 0 },
    );
    frame.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(header_bytes);
    frame.extend_from_slice(main_bytes);
    frame.extend_from_slice(error_bytes);
    if inline_bs {
        frame.extend_from_slice(bs);
    }
    stream.write_all(&frame).await?;
    if !inline_bs {
        stream.write_all(bs).await?;
    }
    stream.flush().await?;
    stream.note_frame(msg_type, int_info);
    Ok(())
}

/// Byte streams up to this size are sent in the same write as the message header.
const COALESCE_BS_MAX: usize = 256 * 1024;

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

/// Append the character for an entity / character reference (`&gt;`, `&#96;`, ...).
///
/// quick-xml (>= 0.38) reports references as separate `Event::GeneralRef` events instead of
/// leaving them inside `Event::Text`, so they must be resolved explicitly; ignoring them
/// silently drops every `<`, `>`, `&`, `"` and `'` that clients escape (e.g. comparisons in
/// rule text sent with EXEC_MY_RULE).
fn push_xml_ref(content: &mut String, r: &quick_xml::events::BytesRef<'_>) {
    match r.as_ref() {
        "lt" => content.push('<'),
        "gt" => content.push('>'),
        "amp" => content.push('&'),
        "quot" => content.push('"'),
        "apos" => content.push('\''),
        other => match r.resolve_char_ref() {
            Ok(Some(ch)) => content.push(ch),
            _ => {
                content.push('&');
                content.push_str(other);
                content.push(';');
            }
        },
    }
}

/// A packed-struct XML message, parsed once: its leaf elements in document order, each
/// with the element that holds it.
#[derive(Debug, Default)]
pub struct XmlDoc {
    leaves: Vec<XmlLeaf>,
}

#[derive(Debug)]
struct XmlLeaf {
    tag: String,
    text: String,
    /// The enclosing element's name and its position among all elements.
    parent: (String, usize),
}

impl XmlDoc {
    pub fn parse(xml: &str) -> Self {
        // (name, position, has child elements, text so far) of each open element.
        let mut open: Vec<(String, usize, bool, String)> = Vec::new();
        let mut seen = 0;
        let mut leaves = Vec::new();
        let mut reader = Reader::from_str(xml);
        let mut buf = Vec::new();
        let parent_of = |open: &mut Vec<(String, usize, bool, String)>| match open.last_mut() {
            Some(p) => {
                p.2 = true;
                (p.0.clone(), p.1)
            }
            None => (String::new(), usize::MAX),
        };
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e)) => {
                    parent_of(&mut open);
                    open.push((e.name().as_ref().to_string(), seen, false, String::new()));
                    seen += 1;
                }
                Ok(Event::Empty(e)) => {
                    let parent = parent_of(&mut open);
                    seen += 1;
                    leaves.push(XmlLeaf {
                        tag: e.name().as_ref().to_string(),
                        text: String::new(),
                        parent,
                    });
                }
                Ok(Event::End(_)) => {
                    if let Some((tag, _, has_children, text)) = open.pop() {
                        if !has_children {
                            let parent = open
                                .last()
                                .map(|p| (p.0.clone(), p.1))
                                .unwrap_or((String::new(), usize::MAX));
                            leaves.push(XmlLeaf { tag, text, parent });
                        }
                    }
                }
                Ok(Event::Text(e)) => {
                    if let Some(top) = open.last_mut() {
                        top.3.push_str(e.as_ref());
                    }
                }
                Ok(Event::GeneralRef(r)) => {
                    if let Some(top) = open.last_mut() {
                        push_xml_ref(&mut top.3, &r);
                    }
                }
                Ok(Event::CData(e)) => {
                    if let Some(top) = open.last_mut() {
                        top.3.push_str(e.as_ref());
                    }
                }
                Ok(Event::Eof) | Err(_) => break,
                _ => {}
            }
            buf.clear();
        }
        XmlDoc { leaves }
    }

    /// The text of the first `<tag>`.
    pub fn tag(&self, tag: &str) -> Option<&str> {
        self.leaves
            .iter()
            .find(|l| l.tag == tag)
            .map(|l| l.text.as_str())
    }

    /// The text of every `<tag>`, in order.
    pub fn all(&self, tag: &str) -> Vec<&str> {
        self.leaves
            .iter()
            .filter(|l| l.tag == tag)
            .map(|l| l.text.as_str())
            .collect()
    }

    /// Every leaf as `(tag, text)`, in document order.
    pub fn leaves(&self) -> impl Iterator<Item = (&str, &str)> {
        self.leaves
            .iter()
            .map(|l| (l.tag.as_str(), l.text.as_str()))
    }

    /// The first `<tag>` as a number (surrounding whitespace allowed).
    pub fn num<T: std::str::FromStr>(&self, tag: &str) -> Option<T> {
        self.tag(tag)?.trim().parse().ok()
    }

    /// The leaves of each `<group>` element, in order.
    fn groups(&self, group: &str) -> Vec<Vec<&XmlLeaf>> {
        let mut out: Vec<(usize, Vec<&XmlLeaf>)> = Vec::new();
        for l in self.leaves.iter().filter(|l| l.parent.0 == group) {
            match out.last_mut() {
                Some((id, v)) if *id == l.parent.1 => v.push(l),
                _ => out.push((l.parent.1, vec![l])),
            }
        }
        out.into_iter().map(|(_, v)| v).collect()
    }

    /// Each `<KeyValPair_PI>` as a map, in order.
    pub fn kvps(&self) -> Vec<HashMap<String, String>> {
        self.groups("KeyValPair_PI")
            .into_iter()
            .map(|g| {
                let keys = g.iter().filter(|l| l.tag == "keyWord");
                let vals = g.iter().filter(|l| l.tag == "svalue");
                keys.zip(vals)
                    .map(|(k, v)| (k.text.clone(), v.text.clone()))
                    .collect()
            })
            .collect()
    }

    /// The first `<KeyValPair_PI>` (empty without one).
    pub fn kvp(&self) -> HashMap<String, String> {
        self.kvps().into_iter().next().unwrap_or_default()
    }

    /// The first `<InxIvalPair_PI>`.
    pub fn inx_ival_pairs(&self) -> Option<Vec<(i32, i32)>> {
        let Some(g) = self.groups("InxIvalPair_PI").into_iter().next() else {
            return Some(Vec::new());
        };
        let inx = g
            .iter()
            .filter(|l| l.tag == "inx")
            .map(|l| l.text.trim().parse().ok());
        let val = g
            .iter()
            .filter(|l| l.tag == "ivalue")
            .map(|l| l.text.trim().parse().ok());
        inx.zip(val).map(|(i, v)| Some((i?, v?))).collect()
    }

    /// The first `<InxValPair_PI>`.
    pub fn inx_val_pairs(&self) -> Option<Vec<(i32, String)>> {
        let Some(g) = self.groups("InxValPair_PI").into_iter().next() else {
            return Some(Vec::new());
        };
        let inx = g
            .iter()
            .filter(|l| l.tag == "inx")
            .map(|l| l.text.trim().parse().ok());
        let val = g
            .iter()
            .filter(|l| l.tag == "svalue")
            .map(|l| l.text.clone());
        inx.zip(val).map(|(i, v)| Some((i?, v))).collect()
    }
}

/// Extract the text content of the first occurrence of `<tag>...</tag>`.
pub fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut in_tag = false;
    let mut content = String::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if e.name().as_ref() == tag => {
                in_tag = true;
                content.clear();
            }
            Ok(Event::End(e)) if in_tag && e.name().as_ref() == tag => {
                return Some(content);
            }
            Ok(Event::Empty(e)) if e.name().as_ref() == tag => {
                return Some(String::new());
            }
            Ok(Event::Text(e)) if in_tag => {
                content.push_str(e.as_ref());
            }
            Ok(Event::GeneralRef(r)) if in_tag => {
                push_xml_ref(&mut content, &r);
            }
            Ok(Event::CData(e)) if in_tag => {
                content.push_str(e.as_ref());
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }
}

/// Build an iRODS `RError_PI` error payload.
pub fn build_rerror_xml(status: i32, msg: &str) -> String {
    format!(
        "<RError_PI>\n<count>1</count>\n<RErrMsg_PI>\n<status>{status}</status>\n<msg>{}</msg>\n</RErrMsg_PI>\n</RError_PI>\n",
        xml_escape(msg)
    )
}

/// Consume what an iRODS client sends right after the TLS handshake of a negotiated
/// connection: the encryption-algorithm header, then the SHARED_SECRET header and its key.
/// Nothing in them is used, but this runs before authentication, so every length is
/// capped like in `read_msg` instead of being allocated as sent.
pub async fn read_tls_preamble<S: AsyncRead + Unpin>(stream: &mut S) -> Result<()> {
    async fn read_capped<S: AsyncRead + Unpin>(stream: &mut S, what: &str) -> Result<Vec<u8>> {
        let mut lbuf = [0u8; 4];
        stream.read_exact(&mut lbuf).await?;
        let len = u32::from_be_bytes(lbuf) as usize;
        if len > MAX_HEADER_LEN {
            bail!("iRODS TLS {what} length {len} exceeds max {MAX_HEADER_LEN}");
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        Ok(buf)
    }
    read_capped(stream, "encryption header").await?;
    let h2 = read_capped(stream, "shared secret header").await?;
    let key_len: usize = xml_tag(&String::from_utf8_lossy(&h2), "msgLen")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if key_len > MAX_HEADER_LEN {
        bail!("iRODS TLS shared secret length {key_len} exceeds max {MAX_HEADER_LEN}");
    }
    if key_len > 0 {
        let mut key_buf = vec![0u8; key_len];
        stream.read_exact(&mut key_buf).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tls_preamble_tests {
    use super::*;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut v = (body.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[tokio::test]
    async fn accepts_a_client_preamble() {
        let mut input = frame(b"<MsgHeader_PI><type>AES-256-CBC</type></MsgHeader_PI>");
        input.extend(frame(
            b"<MsgHeader_PI><type>SHARED_SECRET</type><msgLen>32</msgLen></MsgHeader_PI>",
        ));
        input.extend([7u8; 32]);
        let mut rd = &input[..];
        read_tls_preamble(&mut rd).await.unwrap();
        assert!(rd.is_empty());
    }

    #[tokio::test]
    async fn rejects_forged_lengths_before_reading_them() {
        // A 4 GiB first header, a 4 GiB second header, and a 4 GiB key.
        let huge = 0xFFFF_FFF0u32.to_be_bytes();
        let cases: Vec<Vec<u8>> = vec![
            huge.to_vec(),
            [frame(b"<x/>"), huge.to_vec()].concat(),
            [
                frame(b"<x/>"),
                frame(b"<MsgHeader_PI><msgLen>4294967280</msgLen></MsgHeader_PI>"),
            ]
            .concat(),
        ];
        for input in cases {
            let mut rd = &input[..];
            let err = read_tls_preamble(&mut rd).await.unwrap_err().to_string();
            assert!(err.contains("exceeds max"), "{err}");
        }
    }
}

#[cfg(test)]
mod xml_ref_tests {
    use super::*;

    #[test]
    fn xml_tag_resolves_entity_and_char_references() {
        let xml = "<ExecMyRuleInp_PI><myRule>@external rule { if (*a &gt; 0 &amp;&amp; *b &lt; 2) { writeLine(&quot;stdout&quot;, &apos;x&apos; ++ &#96;y&#96;); } }</myRule></ExecMyRuleInp_PI>";
        assert_eq!(
            xml_tag(xml, "myRule").as_deref(),
            Some("@external rule { if (*a > 0 && *b < 2) { writeLine(\"stdout\", 'x' ++ `y`); } }")
        );
    }

    #[test]
    fn xml_tag_does_not_double_unescape() {
        let xml = "<a><b>&amp;lt;literal&amp;gt;</b></a>";
        assert_eq!(xml_tag(xml, "b").as_deref(), Some("&lt;literal&gt;"));
        assert_eq!(
            XmlDoc::parse("<a><b>x &gt; y</b><b>&#10;</b></a>").all("b"),
            vec!["x > y", "\n"]
        );
    }
}

#[cfg(test)]
mod xml_genquery_cond_tests {
    use super::*;

    #[test]
    fn escaped_genquery_operators_survive() {
        let xml = "<InxValPair_PI><iiLen>1</iiLen><inx>203</inx><svalue>&lt;&gt; 'rodsgroup'</svalue></InxValPair_PI>";
        assert_eq!(
            XmlDoc::parse(xml).inx_val_pairs(),
            Some(vec![(203, "<> 'rodsgroup'".to_string())])
        );
    }
}

#[cfg(test)]
mod framing_tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Writer that records how many write calls a frame took.
    #[derive(Default)]
    struct CountingWriter {
        buf: Vec<u8>,
        writes: usize,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<io::Result<usize>> {
            let me = self.get_mut();
            me.writes += 1;
            me.buf.extend_from_slice(b);
            Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl FrameSink for CountingWriter {}

    async fn roundtrip(bs_len: usize) -> (IrodsMsg, usize, Vec<u8>) {
        let bs: Vec<u8> = (0..bs_len).map(|i| (i % 251) as u8).collect();
        let mut w = CountingWriter::default();
        write_msg(
            &mut w,
            "RODS_API_REPLY",
            bs_len as i32,
            "<a>1</a>",
            "<e/>",
            &bs,
        )
        .await
        .unwrap();
        let mut r = &w.buf[..];
        let msg = read_msg(&mut r).await.unwrap().unwrap();
        assert!(r.is_empty(), "trailing bytes after frame");
        (msg, w.writes, bs)
    }

    #[tokio::test]
    async fn small_frame_is_one_write_and_roundtrips() {
        // A 4 KiB data object read reply must go out as a single write (one TCP segment /
        // TLS record), not as length + header + body pieces.
        let (msg, writes, bs) = roundtrip(4096).await;
        assert_eq!(writes, 1);
        assert_eq!(msg.msg_type, "RODS_API_REPLY");
        assert_eq!(msg.int_info, 4096);
        assert_eq!(msg.main_msg, "<a>1</a>");
        assert_eq!(msg.error_msg, "<e/>");
        assert_eq!(msg.bs, bs);
    }

    #[tokio::test]
    async fn large_bs_is_written_without_copy_and_roundtrips() {
        let (msg, writes, bs) = roundtrip(COALESCE_BS_MAX + 1).await;
        assert_eq!(writes, 2);
        assert_eq!(msg.bs, bs);
    }
}
