//! Minimal HTTP forward proxy that records request/response metadata for defensive replay.
//!
//! Two modes:
//! - plain HTTP forward proxy (`serve_proxy`);
//! - HTTPS MITM with a managed local CA (`mitm::serve_proxy_mitm`).

pub mod mitm;

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRecord {
    pub id: String,
    pub recorded_at: String,
    pub request_line: String,
    pub host: String,
    /// The scheme for origin-form replay URLs. Older flow records may not
    /// have this field; replay falls back to `http` unless the request line
    /// used an absolute HTTPS URL.
    #[serde(default)]
    pub scheme: Option<String>,
    pub status_line: Option<String>,
    pub request_headers: Vec<String>,
    pub response_headers: Vec<String>,
    pub body_preview: String,
}

pub fn flows_root() -> PathBuf {
    PathBuf::from(".owsap").join("flows")
}

pub fn save_flow(flow: &FlowRecord) -> Result<PathBuf, ProxyError> {
    let root = flows_root();
    fs::create_dir_all(&root)?;
    let path = root.join(format!("{}.json", flow.id));
    fs::write(&path, serde_json::to_string_pretty(flow)?)?;
    Ok(path)
}

pub fn load_flow(id: &str) -> Result<FlowRecord, ProxyError> {
    let path = flows_root().join(format!("{id}.json"));
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

pub fn list_flows() -> Result<Vec<String>, ProxyError> {
    let root = flows_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    for e in fs::read_dir(root)? {
        let e = e?;
        if let Some(name) = e.path().file_stem().and_then(|s| s.to_str()) {
            ids.push(name.to_string());
        }
    }
    ids.sort();
    Ok(ids)
}

/// Build a flow record from a raw request chunk and raw response text and
/// persist it. Used by both HTTP and MITM paths.
pub fn record_flow(request_line: &str, request_headers: &[String], host: &str, resp_text: &str) {
    record_flow_with_scheme(request_line, request_headers, host, "http", resp_text);
}

/// Build a flow record with an explicit scheme for origin-form replay URLs.
/// MITM paths pass `https`; absolute request targets still win over the
/// caller-provided default.
pub fn record_flow_with_scheme(
    request_line: &str,
    request_headers: &[String],
    host: &str,
    scheme: &str,
    resp_text: &str,
) {
    let status_line = resp_text.lines().next().map(|s| s.to_string());
    let mut resp_headers = Vec::new();
    for line in resp_text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        resp_headers.push(line.to_string());
    }
    let body_preview = body_of(resp_text);
    let scheme = if request_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|target| target.starts_with("http://"))
    {
        "http"
    } else if request_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|target| target.starts_with("https://"))
    {
        "https"
    } else {
        scheme
    };
    let flow = FlowRecord {
        id: Uuid::new_v4().to_string(),
        recorded_at: time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        request_line: request_line.to_string(),
        host: host.to_string(),
        scheme: Some(scheme.to_string()),
        status_line,
        request_headers: request_headers.to_vec(),
        response_headers: resp_headers,
        body_preview,
    };
    let _ = save_flow(&flow);
}

fn body_of(resp_text: &str) -> String {
    resp_text
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .chars()
        .take(500)
        .collect()
}

/// Serve a loopback HTTP forward proxy (CONNECT rejected — HTTP only until CA configured).
pub async fn serve_proxy(port: u16) -> Result<(), ProxyError> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    tracing::info!(port, "owsap-proxy listening (HTTP forward only)");
    loop {
        let (mut client, _) = listener.accept().await?;
        tokio::spawn(async move {
            if let Err(e) = handle_client(&mut client).await {
                tracing::warn!(error = %e, "proxy connection error");
            }
        });
    }
}

async fn handle_client(client: &mut TcpStream) -> Result<(), ProxyError> {
    let mut buf = vec![0u8; 65536];
    let n = client.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let request_line = req.lines().next().unwrap_or("").trim().to_string();
    if request_line.to_ascii_uppercase().starts_with("CONNECT ") {
        let resp = b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 43\r\n\r\nTLS MITM disabled; configure local CA first\r\n";
        client.write_all(resp).await?;
        return Ok(());
    }
    handle_plain_bytes(client, &buf[..n]).await
}

/// Forward already-read HTTP request bytes to the origin and record the
/// flow. Shared by the plain path and the MITM fallback path.
pub async fn handle_plain_bytes(client: &mut TcpStream, bytes: &[u8]) -> Result<(), ProxyError> {
    let req = String::from_utf8_lossy(bytes);
    let mut lines = req.lines();
    let request_line = lines.next().unwrap_or("").to_string();
    let mut req_headers = Vec::new();
    let mut host = String::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        req_headers.push(line.to_string());
        if let Some(rest) = line.strip_prefix("Host:") {
            host = rest.trim().to_string();
        }
    }
    if host.is_empty() {
        return Err(ProxyError::Msg("missing Host".into()));
    }
    let (hostname, port) = if let Some((h, p)) = host.rsplit_once(':') {
        (h.to_string(), p.parse().unwrap_or(80))
    } else {
        (host.clone(), 80)
    };
    let mut upstream = TcpStream::connect((hostname.as_str(), port)).await?;
    upstream.write_all(bytes).await?;
    let mut resp_buf = vec![0u8; 65536];
    let rn = upstream.read(&mut resp_buf).await?;
    client.write_all(&resp_buf[..rn]).await?;
    let resp_text = String::from_utf8_lossy(&resp_buf[..rn]);
    record_flow(&request_line, &req_headers, &host, &resp_text);
    Ok(())
}

pub fn flow_to_target_url(flow: &FlowRecord) -> Option<String> {
    let parts: Vec<_> = flow.request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let path = parts[1];
    if path.starts_with("http://") || path.starts_with("https://") {
        return Some(path.to_string());
    }
    let scheme = flow
        .scheme
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("http");
    Some(format!("{scheme}://{}{}", flow.host, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_url_absolute() {
        let f = FlowRecord {
            id: "1".into(),
            recorded_at: "".into(),
            request_line: "GET http://example.com/a HTTP/1.1".into(),
            host: "example.com".into(),
            scheme: None,
            status_line: None,
            request_headers: vec![],
            response_headers: vec![],
            body_preview: String::new(),
        };
        assert_eq!(flow_to_target_url(&f).unwrap(), "http://example.com/a");
    }

    #[test]
    fn https_origin_form_uses_recorded_scheme() {
        let f = FlowRecord {
            id: "2".into(),
            recorded_at: "".into(),
            request_line: "GET /secure?x=1 HTTP/1.1".into(),
            host: "example.com:8443".into(),
            scheme: Some("https".into()),
            status_line: Some("HTTP/1.1 200 OK".into()),
            request_headers: vec![],
            response_headers: vec![],
            body_preview: String::new(),
        };
        assert_eq!(
            flow_to_target_url(&f).unwrap(),
            "https://example.com:8443/secure?x=1"
        );
    }

    /// Legacy records without a scheme default to HTTP replay.
    #[test]
    fn legacy_flow_defaults_to_http() {
        let f = FlowRecord {
            id: "3".into(),
            recorded_at: "".into(),
            request_line: "GET /a HTTP/1.1".into(),
            host: "example.com".into(),
            scheme: None,
            status_line: None,
            request_headers: vec![],
            response_headers: vec![],
            body_preview: String::new(),
        };
        assert_eq!(flow_to_target_url(&f).unwrap(), "http://example.com/a");
    }

    #[tokio::test]
    async fn plain_proxy_rejects_connect_with_405() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.expect("accept");
            let _ = handle_client(&mut client).await;
        });

        let mut client = TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .expect("write");
        let mut buf = vec![0u8; 1024];
        let n = client.read(&mut buf).await.expect("read");
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(text.contains("405"), "CONNECT rejected: {text}");
    }
}
