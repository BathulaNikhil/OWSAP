//! gRPC server-reflection discovery.
//!
//! Sends a `grpc.reflection.v1.ServerReflection/ServerReflectionInfo`
//! unary call (ListServices) over HTTP/2 — `h2c` cleartext for `http://`
//! targets and `h2s` over TLS (WebPKI roots + configured extra roots +
//! `OWSAP_CA`) for `https://` targets. When reflection answers, the
//! service list is reported and a bounded pass of
//! `FileContainingSymbol` fetches enumerates fully-qualified method
//! names from the file descriptors.
//!
//! Guards: SSRF validation on the target host, connect/handshake
//! timeouts, response size cap, and a hard cap on the number of
//! services/methods enumerated. Only read-only reflection RPCs are
//! issued; application methods are never invoked.

use super::{rustls_root_store, validate_url, ClientConfig};
use bytes::Bytes;
use prost::Message as ProstMessage;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

const REFLECTION_PATH: &str = "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_BYTES: usize = 1_048_576;
const MAX_SERVICES_TO_EXPAND: usize = 16;
const MAX_METHODS: usize = 256;

// ---- minimal reflection / descriptor wire types (prost) ----

#[derive(Clone, PartialEq, ::prost::Message)]
struct ServerReflectionResponse {
    #[prost(message, optional, tag = "4")]
    file_descriptor_response: Option<FileDescriptorResponse>,
    #[prost(message, optional, tag = "7")]
    list_services_response: Option<ListServiceResponse>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct ListServiceResponse {
    #[prost(message, repeated, tag = "1")]
    service: Vec<ServiceResponse>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct ServiceResponse {
    #[prost(string, tag = "1")]
    name: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct FileDescriptorResponse {
    #[prost(message, repeated, tag = "1")]
    file_descriptor_proto: Vec<FileDescriptorProtoLite>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct FileDescriptorProtoLite {
    // descriptor.proto: FileDescriptorProto.service = 6.
    #[prost(message, repeated, tag = "6")]
    service: Vec<ServiceDescriptorProtoLite>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct ServiceDescriptorProtoLite {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, repeated, tag = "2")]
    method: Vec<MethodDescriptorProtoLite>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct MethodDescriptorProtoLite {
    #[prost(string, tag = "1")]
    name: String,
}

// ---- public report ----

#[derive(Debug, Clone, Default)]
pub struct GrpcMethod {
    pub service: String,
    pub name: String,
}

impl std::fmt::Display for GrpcMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.service, self.name)
    }
}

#[derive(Debug, Clone, Default)]
pub struct GrpcProbeReport {
    pub endpoint: String,
    /// Reflection answered ListServices with a valid response.
    pub reflection: bool,
    pub services: Vec<String>,
    pub methods: Vec<GrpcMethod>,
    /// Reflection worked over cleartext HTTP/2 (no TLS).
    pub cleartext: bool,
    /// Server appears to require mutual TLS (client certificate).
    pub mtls_likely: bool,
    pub error: Option<String>,
}

/// Probe server reflection for a gRPC endpoint rooted at `base_url`
/// (scheme selects h2c vs h2s, host/port select the server).
pub async fn probe_grpc_reflection(base_url: &str, cfg: &ClientConfig) -> GrpcProbeReport {
    let mut report = GrpcProbeReport {
        endpoint: base_url.to_string(),
        ..GrpcProbeReport::default()
    };
    let parsed = match url::Url::parse(base_url) {
        Ok(u) => u,
        Err(e) => {
            report.error = Some(format!("invalid grpc url: {e}"));
            return report;
        }
    };
    let tls = match parsed.scheme() {
        "http" => false,
        "https" => true,
        other => {
            report.error = Some(format!("unsupported scheme: {other}"));
            return report;
        }
    };
    if let Err(e) = validate_url(&parsed, cfg.allow_private) {
        report.error = Some(e.to_string());
        return report;
    }
    let host = match parsed.host_str() {
        Some(h) => h.to_string(),
        None => {
            report.error = Some("missing host".into());
            return report;
        }
    };
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if tls { 443 } else { 80 });
    report.cleartext = !tls;

    let stream = match open_stream(parsed.scheme(), &host, port, cfg).await {
        Ok(s) => s,
        Err(e) => {
            let lower = e.to_ascii_lowercase();
            if lower.contains("alert") || lower.contains("certificate") {
                report.mtls_likely = true;
            }
            report.error = Some(format!("connect failed: {e}"));
            return report;
        }
    };
    let (mut send_req, connection) = match h2::client::Builder::new().handshake(stream).await {
        Ok(pair) => pair,
        Err(e) => {
            report.error = Some(format!("h2 handshake failed: {e}"));
            return report;
        }
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });

    // ListServices.
    let list_req = encode_string_request(7, ""); // field 7 = list_services
    let resp = match call_reflection(&mut send_req, &parsed, list_req).await {
        Ok(CallOutcome::Reply(r)) => r,
        Ok(CallOutcome::GrpcError {
            status, message, ..
        }) => {
            if status == 16 {
                report.mtls_likely = true;
            }
            report.error = Some(format!("grpc status {status}: {message}"));
            return report;
        }
        Err(e) => {
            report.error = Some(format!("reflection call failed: {e}"));
            return report;
        }
    };
    let reflection = ServerReflectionResponse::decode(resp.as_ref())
        .ok()
        .and_then(|r| r.list_services_response)
        .map(|l| l.service.into_iter().map(|s| s.name).collect::<Vec<_>>());
    let Some(services) = reflection else {
        report.error = Some("reflection endpoint did not answer ListServices".into());
        return report;
    };
    report.reflection = true;
    report.services = services.clone();

    // Bounded method enumeration: one FileContainingSymbol call per
    // non-reflection service (best effort; parse failures tolerated).
    for service in services.iter().take(MAX_SERVICES_TO_EXPAND) {
        if service.starts_with("grpc.reflection.") {
            continue;
        }
        if report.methods.len() >= MAX_METHODS {
            break;
        }
        let req = encode_string_request(4, service); // field 4 = file_containing_symbol
        let Ok(CallOutcome::Reply(bytes)) = call_reflection(&mut send_req, &parsed, req).await
        else {
            continue;
        };
        let Some(resp) = ServerReflectionResponse::decode(bytes.as_ref()).ok() else {
            continue;
        };
        for file in resp
            .file_descriptor_response
            .map(|f| f.file_descriptor_proto)
            .unwrap_or_default()
        {
            for svc in file.service {
                for m in svc.method {
                    if report.methods.len() >= MAX_METHODS {
                        break;
                    }
                    report.methods.push(GrpcMethod {
                        service: svc.name.clone(),
                        name: m.name,
                    });
                }
            }
        }
    }
    report
}

enum CallOutcome {
    Reply(Bytes),
    GrpcError { status: u32, message: String },
}

/// Encode a single string field (length-delimited) request message:
/// varint tag ((field << 3) | 2), varint length, UTF-8 bytes.
fn encode_string_request(field: u8, value: &str) -> Vec<u8> {
    let mut out = vec![(field << 3) | 2];
    let mut len = value.len() as u32;
    loop {
        let mut b = (len & 0x7f) as u8;
        len >>= 7;
        if len > 0 {
            b |= 0x80;
        }
        out.push(b);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(value.as_bytes());
    out
}

async fn call_reflection(
    send_req: &mut h2::client::SendRequest<Bytes>,
    url: &url::Url,
    payload: Vec<u8>,
) -> Result<CallOutcome, String> {
    use futures::future::poll_fn;
    poll_fn(|cx| send_req.poll_ready(cx))
        .await
        .map_err(|e| format!("not ready: {e}"))?;
    let authority = url
        .host_str()
        .map(|h| match url.port() {
            Some(p) => format!("{h}:{p}"),
            None => h.to_string(),
        })
        .unwrap_or_default();
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(REFLECTION_PATH)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "OWSAP/1.0")
        .header("x-grpc-timeout", "10S")
        .body(())
        .map_err(|e| format!("build request: {e}"))?;
    // h2 needs the authority; pass an absolute URI when possible.
    let request = if !authority.is_empty() {
        let mut req = request;
        *req.uri_mut() = format!("{}://{authority}{REFLECTION_PATH}", url.scheme())
            .parse()
            .map_err(|e| format!("build uri: {e}"))?;
        req
    } else {
        request
    };
    let (resp_fut, mut send_stream) = send_req
        .send_request(request, false)
        .map_err(|e| format!("send request: {e}"))?;
    send_stream
        .send_data(Bytes::from(frame(payload)), true)
        .map_err(|e| format!("send data: {e}"))?;
    let timeout = tokio::time::Duration::from_secs(CALL_TIMEOUT.as_secs());
    let resp = tokio::time::timeout(timeout, resp_fut)
        .await
        .map_err(|_| "timeout waiting for response".to_string())?
        .map_err(|e| format!("response failed: {e}"))?;
    let mut body = resp.into_body();
    let mut raw: Vec<u8> = Vec::new();
    loop {
        if raw.len() > MAX_RESPONSE_BYTES {
            return Err("response exceeded size cap".into());
        }
        match tokio::time::timeout(timeout, body.data()).await {
            Ok(Some(Ok(chunk))) => raw.extend_from_slice(&chunk),
            Ok(Some(Err(e))) => return Err(format!("body error: {e}")),
            Ok(None) => break,
            Err(_) => return Err("timeout reading body".into()),
        }
    }
    let trailers = body
        .trailers()
        .await
        .map_err(|e| format!("trailers: {e}"))?;
    if let Some(t) = &trailers {
        if let Some(status) = t.get("grpc-status").and_then(|v| v.to_str().ok()) {
            let status: u32 = status.parse().unwrap_or(0);
            if status != 0 {
                let message = t
                    .get("grpc-message")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                return Ok(CallOutcome::GrpcError { status, message });
            }
        }
    }
    let Some(payload) = unframe(&raw) else {
        return Err("invalid grpc frame".into());
    };
    Ok(CallOutcome::Reply(Bytes::from(payload)))
}

fn frame(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 5);
    out.push(0u8);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Decode the first gRPC message from a raw body. Additional messages
/// (streaming responses) are ignored after the first reply.
fn unframe(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 5 || raw[0] != 0 {
        return None;
    }
    let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if raw.len() < 5 + len {
        return None;
    }
    Some(raw[5..5 + len].to_vec())
}

async fn open_stream(
    scheme: &str,
    host: &str,
    port: u16,
    cfg: &ClientConfig,
) -> Result<GrpcStream, String> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("tcp connect: {e}"))?;
    if scheme != "https" {
        return Ok(GrpcStream::Plain(tcp));
    }
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls_root_store(cfg))
        .with_no_client_auth();
    let connector = tokio_rustls::client::TlsConnector::from(std::sync::Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid server name: {e}"))?;
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "tls connect timeout".to_string())?
        .map_err(|e| format!("tls connect: {e}"))?;
    Ok(GrpcStream::Tls(Box::new(tls)))
}

enum GrpcStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            GrpcStream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            GrpcStream::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            GrpcStream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            GrpcStream::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            GrpcStream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            GrpcStream::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            GrpcStream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            GrpcStream::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

// ---- unit tests (frame codec only; no network) ----

#[test]
fn frames_round_trip() {
    let payload = b"\x0a\x05hello".to_vec();
    let framed = frame(payload.clone());
    assert_eq!(framed.len(), payload.len() + 5);
    assert_eq!(unframe(&framed), Some(payload));
}

#[test]
fn unframe_rejects_garbage() {
    assert_eq!(unframe(b""), None);
    assert_eq!(unframe(b"\x01\x00\x00\x00\x02ab"), None); // compressed flag
    assert_eq!(unframe(b"\x00\x00\x00\x00\x05ab"), None); // truncated
}

#[test]
fn reflection_request_encodes_list_services() {
    // field 7, empty string => tag 0x3a + len 0.
    assert_eq!(encode_string_request(7, ""), vec![0x3a, 0x00]);
    assert_eq!(
        encode_string_request(4, "svc.Echo"),
        [vec![0x22, 0x08], b"svc.Echo".to_vec()].concat()
    );
}

#[test]
fn list_services_response_decodes() {
    let resp = ListServiceResponse {
        service: vec![
            ServiceResponse {
                name: "greeter.Greeter".into(),
            },
            ServiceResponse {
                name: "grpc.reflection.v1.ServerReflection".into(),
            },
        ],
    };
    let mut inner = resp.encode_to_vec();
    // wrap: field 7 (list_services_response) length-delimited.
    // (use the same varint-length helper as requests)
    let mut outer = encode_string_request(7, "");
    outer.clear();
    outer.push(0x3a);
    let mut len = inner.len() as u32;
    loop {
        let mut b = (len & 0x7f) as u8;
        len >>= 7;
        if len > 0 {
            b |= 0x80;
        }
        outer.push(b);
        if len == 0 {
            break;
        }
    }
    outer.append(&mut inner);
    let parsed = ServerReflectionResponse::decode(outer.as_slice()).unwrap();
    let services = parsed
        .list_services_response
        .unwrap()
        .service
        .into_iter()
        .map(|s| s.name)
        .collect::<Vec<_>>();
    assert_eq!(
        services,
        ["greeter.Greeter", "grpc.reflection.v1.ServerReflection"]
    );
}
