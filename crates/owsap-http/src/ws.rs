//! WebSocket handshake probing.
//!
//! Performs read-only upgrade handshakes to check:
//! - whether a forged cross-origin `Origin` header is accepted
//!   (cross-site WebSocket hijacking surface),
//! - whether the endpoint accepts unauthenticated connections,
//! - whether it reflects back a client-chosen subprotocol (no
//!   subprotocol validation),
//! - and, only on authenticated connections, a tiny safe echo probe
//!   to confirm the channel is live.
//!
//! All connects are bounded by timeouts and subject to the same SSRF
//! gate as the HTTP client. `ws://` plain and `wss://` (TLS, trusting
//! WebPKI roots + configured extra roots + `OWSAP_CA`) are supported.

use super::{rustls_root_store, validate_url, AuthProfile, ClientConfig};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::Role;

const FORGED_ORIGIN: &str = "https://attacker.example";
const PROBE_SUBPROTOCOL: &str = "owsap-probe";
const ECHO_TOKEN: &str = "owsap-ws-echo-probe";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const ECHO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEAD_BYTES: usize = 8192;

#[derive(Debug, Clone, Default)]
pub struct WsProbeReport {
    pub url: String,
    /// Server accepted a handshake with a forged cross-origin `Origin`.
    pub origin_forged_accepted: bool,
    /// Server accepted a handshake with no credentials at all.
    pub unauthenticated_accepted: bool,
    /// Server accepted a handshake with credentials attached.
    pub authenticated_accepted: bool,
    /// Server reflected back the client-chosen subprotocol name.
    pub subprotocol_accepted: Option<String>,
    /// Authenticated echo probe round-tripped the token.
    pub echo_ok: bool,
    /// Human-readable error when probing could not run.
    pub error: Option<String>,
}

impl WsProbeReport {
    /// True when any handshake was accepted (i.e. the endpoint is a
    /// live WebSocket service).
    pub fn live(&self) -> bool {
        self.origin_forged_accepted || self.unauthenticated_accepted || self.authenticated_accepted
    }
}

/// Probe a WebSocket endpoint. `auth` is attached on the authenticated
/// attempt only (and skipped entirely when empty).
pub async fn probe_websocket(url: &str, auth: &AuthProfile, cfg: &ClientConfig) -> WsProbeReport {
    let mut report = WsProbeReport {
        url: url.to_string(),
        ..WsProbeReport::default()
    };
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(e) => {
            report.error = Some(format!("invalid websocket url: {e}"));
            return report;
        }
    };
    let tls = match parsed.scheme() {
        "ws" => false,
        "wss" => true,
        other => {
            report.error = Some(format!("unsupported scheme: {other}"));
            return report;
        }
    };
    // SSRF gate: reuse the HTTP validator with the scheme rewritten.
    let mut probe_url = parsed.clone();
    if probe_url
        .set_scheme(if tls { "https" } else { "http" })
        .is_err()
    {
        report.error = Some("invalid websocket url".into());
        return report;
    }
    if let Err(e) = validate_url(&probe_url, cfg.allow_private) {
        report.error = Some(e.to_string());
        return report;
    }

    let has_auth = !auth.headers.is_empty() || auth.cookie.is_some() || auth.basic.is_some();

    // 1) Forged cross-origin Origin header, no credentials.
    let (status, _, _) =
        run_attempt(&parsed, tls, cfg, vec![("Origin", FORGED_ORIGIN)], None).await;
    report.origin_forged_accepted = status == Some(101);

    // 2) Unauthenticated handshake + subprotocol reflection.
    let (status, subprotocol, _) = run_attempt(
        &parsed,
        tls,
        cfg,
        vec![("Sec-WebSocket-Protocol", PROBE_SUBPROTOCOL)],
        None,
    )
    .await;
    report.unauthenticated_accepted = status == Some(101);
    if status == Some(101) {
        report.subprotocol_accepted = subprotocol;
    }

    // 3) Authenticated handshake: subprotocol + safe echo probe.
    if has_auth {
        let extra = vec![("Sec-WebSocket-Protocol", PROBE_SUBPROTOCOL)];
        let (status, _, stream) = run_attempt(&parsed, tls, cfg, extra, Some(auth)).await;
        report.authenticated_accepted = status == Some(101);
        if let Some(reader) = stream {
            report.echo_ok = echo_probe(reader).await;
        }
    }

    if report.error.is_none() && !report.live() {
        report.error = Some("no websocket handshake accepted".into());
    }
    report
}

fn auth_headers(auth: &AuthProfile) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = auth
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(cookie) = &auth.cookie {
        out.push(("Cookie".into(), cookie.clone()));
    }
    if let Some((user, pass)) = &auth.basic {
        let cred = base64_encode(format!("{user}:{pass}").as_bytes());
        out.push(("Authorization".into(), format!("Basic {cred}")));
    }
    out
}

struct AttemptResult {
    status: Option<u16>,
    subprotocol: Option<String>,
    stream: Option<BufReader<WsTransport>>,
}

async fn run_attempt(
    url: &url::Url,
    tls: bool,
    cfg: &ClientConfig,
    extra: Vec<(&str, &str)>,
    auth: Option<&AuthProfile>,
) -> (Option<u16>, Option<String>, Option<BufReader<WsTransport>>) {
    let inner = async {
        let mut transport = open_transport(url, tls, cfg).await?;
        let key = ws_key();
        let mut head = String::new();
        let path_q = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let path_q = if path_q.is_empty() {
            "/".to_string()
        } else {
            path_q
        };
        let host = host_header(url);
        head.push_str(&format!("GET {path_q} HTTP/1.1\r\n"));
        head.push_str(&format!("Host: {host}\r\n"));
        head.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n");
        head.push_str("Sec-WebSocket-Version: 13\r\n");
        head.push_str(&format!("Sec-WebSocket-Key: {key}\r\n"));
        for (k, v) in &extra {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(a) = auth {
            for (k, v) in auth_headers(a) {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        head.push_str("\r\n");
        transport.write_all(head.as_bytes()).await.ok()?;
        let mut reader = BufReader::new(transport);
        let head_text = read_head(&mut reader).await?;
        let (status, headers) = parse_head(&head_text);
        let subprotocol = headers.get("sec-websocket-protocol").cloned();
        let stream = if status == Some(101) {
            Some(reader)
        } else {
            None
        };
        Some(AttemptResult {
            status,
            subprotocol,
            stream,
        })
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, inner).await {
        Ok(Some(r)) => (r.status, r.subprotocol, r.stream),
        _ => (None, None, None),
    }
}

async fn open_transport(url: &url::Url, tls: bool, cfg: &ClientConfig) -> Option<WsTransport> {
    let host = url.host_str()?.to_string();
    let port = url
        .port_or_known_default()
        .unwrap_or(if tls { 443 } else { 80 });
    let stream = TcpStream::connect((host.clone(), port)).await.ok()?;
    if !tls {
        return Some(WsTransport::Plain(stream));
    }
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls_root_store(cfg))
        .with_no_client_auth();
    let connector = tokio_rustls::client::TlsConnector::from(std::sync::Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(host).ok()?;
    connector
        .connect(server_name, stream)
        .await
        .map(|s| WsTransport::Tls(Box::new(s)))
        .ok()
}

async fn read_head(reader: &mut BufReader<WsTransport>) -> Option<String> {
    let mut buf = Vec::new();
    let mut end = false;
    while buf.len() <= MAX_HEAD_BYTES && !end {
        let mut line = Vec::new();
        let n = reader.read_until(b'\n', &mut line).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&line);
        if line == b"\r\n" || line == b"\n" {
            end = true;
        }
    }
    if buf.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_head(head: &str) -> (Option<u16>, HashMap<String, String>) {
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok());
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status, headers)
}

/// Send the echo token on an authenticated connection and confirm the
/// server returns it. Times out cleanly; never mutates server state.
async fn echo_probe(reader: BufReader<WsTransport>) -> bool {
    use futures::{SinkExt, StreamExt};
    let inner = async {
        let mut ws =
            tokio_tungstenite::WebSocketStream::from_raw_socket(reader, Role::Client, None).await;
        ws.send(tokio_tungstenite::tungstenite::protocol::Message::text(
            ECHO_TOKEN,
        ))
        .await
        .ok()?;
        while let Some(msg) = ws.next().await {
            if let Ok(m) = msg {
                if m.is_text() || m.is_binary() {
                    // Echo confirms the channel; a non-echo message still
                    // proves liveness but does not round-trip the token.
                    return Some(m.to_string().contains(ECHO_TOKEN));
                }
            }
        }
        None
    };
    matches!(
        tokio::time::timeout(ECHO_TIMEOUT, inner).await,
        Ok(Some(true))
    )
}

fn host_header(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    let tls = url.scheme() == "wss";
    let default = if tls { 443 } else { 80 };
    match url.port() {
        Some(p) if p != default => format!("{host}:{p}"),
        _ => host.to_string(),
    }
}

/// Random-ish 16-byte key material rendered as base64 for
/// `Sec-WebSocket-Key`. Not cryptographic-grade (it never needs to be).
fn ws_key() -> String {
    let mut state = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| {
            (d.as_nanos() as u64) ^ (std::process::id() as u64).wrapping_mul(0x9E3779B97F4A7C15)
        })
        .unwrap_or(0x853c49e6748fea9b);
    let mut key = [0u8; 16];
    for slot in key.iter_mut() {
        // xorshift64 star
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        *slot = state.wrapping_mul(0x2545F4914F6CDD1D).to_be_bytes()[0];
    }
    base64_encode(&key)
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = |i: usize| *chunk.get(i).unwrap_or(&0) as u32;
        let n = (b(0) << 16) | (b(1) << 8) | b(2);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

enum WsTransport {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for WsTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsTransport::Plain(s) => Pin::new(s).poll_read(cx, buf),
            WsTransport::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            WsTransport::Plain(s) => Pin::new(s).poll_write(cx, buf),
            WsTransport::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsTransport::Plain(s) => Pin::new(s).poll_flush(cx),
            WsTransport::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsTransport::Plain(s) => Pin::new(s).poll_shutdown(cx),
            WsTransport::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
