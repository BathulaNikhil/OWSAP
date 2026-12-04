//! HTTPS MITM interception backed by a managed local CA.
//!
//! The proxy terminates TLS from clients with per-host leaf certificates
//! minted on the fly from a local CA created by `owsap-proxy ca init`.
//! The CA private key never leaves the user's machine: it is written with
//! owner-only permissions and is never printed or transmitted. Upstream
//! connections are verified against the platform web roots (plus an
//! optional extra CA) so interception does not silently weaken origin
//! authenticity.

use crate::ProxyError;
use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Directory that holds the local CA (`ca.pem`, `ca-key.pem`).
pub fn ca_dir() -> PathBuf {
    PathBuf::from(".owsap").join("ca")
}

/// A generated or loaded CA: cert PEM, key PEM, and the DER cert.
#[derive(Debug, Clone)]
pub struct CaBundle {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: Vec<u8>,
}

/// Generate a new self-signed CA (ECDSA P-256, max CA path).
/// The private key is returned as PEM; callers must persist it with
/// owner-only permissions (see [`save_ca`]).
pub fn generate_ca() -> Result<CaBundle, ProxyError> {
    let key = KeyPair::generate().map_err(|e| ProxyError::Msg(format!("ca keygen: {e}")))?;
    let key_pem = key.serialize_pem();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
    ];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "OWSAP Local CA");
    params.distinguished_name = dn;
    let cert = params
        .self_signed(&key)
        .map_err(|e| ProxyError::Msg(format!("ca cert: {e}")))?;
    Ok(CaBundle {
        cert_pem: cert.pem(),
        key_pem,
        cert_der: cert.der().to_vec(),
    })
}

/// Persist the CA bundle (key file owner-only, best effort perms).
pub fn save_ca(dir: &Path, bundle: &CaBundle) -> Result<(), ProxyError> {
    std::fs::create_dir_all(dir)?;
    let cert_path = dir.join("ca.pem");
    let key_path = dir.join("ca-key.pem");
    std::fs::write(&cert_path, &bundle.cert_pem)?;
    std::fs::write(&key_path, &bundle.key_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Load a CA bundle from `dir` (`ca.pem` + `ca-key.pem`).
pub fn load_ca(dir: &Path) -> Result<CaBundle, ProxyError> {
    let cert_pem = std::fs::read_to_string(dir.join("ca.pem"))?;
    let key_pem = std::fs::read_to_string(dir.join("ca-key.pem"))?;
    let cert_der = parse_pem_certs(&cert_pem)
        .into_iter()
        .next()
        .ok_or_else(|| ProxyError::Msg("ca.pem contains no certificate".into()))?
        .to_vec();
    Ok(CaBundle {
        cert_pem,
        key_pem,
        cert_der,
    })
}

/// SHA-256 fingerprint of the CA cert, displayed as `AA:BB:...` hex.
pub fn ca_fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(der);
    hash.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Extract CERTIFICATE PEM blocks as DERs.
fn parse_pem_certs(pem: &str) -> Vec<CertificateDer<'static>> {
    pem::parse_many(pem.as_bytes())
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| CertificateDer::from(p.contents().to_vec()))
        .collect()
}

// ---------- rustls Signer adapter for rcgen keys ----------

struct RcgenSigner {
    key: Arc<KeyPair>,
}

impl std::fmt::Debug for RcgenSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never leak key material through Debug output.
        f.debug_struct("RcgenSigner")
            .field("algorithm", &self.key.algorithm())
            .finish()
    }
}

impl rustls::sign::Signer for RcgenSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        use rcgen::SigningKey;
        self.key
            .sign(message)
            .map_err(|_| rustls::Error::General("rcgen sign failed".into()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        // Leaf keys are always ECDSA P-256 (see `generate_ca`/`leaf_for`).
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

impl rustls::sign::SigningKey for RcgenSigner {
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        // `SignatureScheme::algorithm()` is crate-private; the ECDSA
        // P-256 + SHA-256 combination corresponds to the `ECDSA`
        // certificate signature algorithm id.
        rustls::SignatureAlgorithm::ECDSA
    }

    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        if offered.contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(RcgenSigner {
                key: Arc::clone(&self.key),
            }))
        } else {
            None
        }
    }
}

// ---------- per-host leaf resolver ----------

/// Mints and caches leaf certificates for intercepted hosts. The
/// `fallback` host (usually the CONNECT target) is used when the client
/// sends no SNI — notably for IP targets, where SNI is typically absent.
struct LeafResolver {
    issuer: Arc<Mutex<rcgen::Issuer<'static, KeyPair>>>,
    leaves: Arc<Mutex<HashMap<String, Arc<CertifiedKey>>>>,
    fallback: String,
}

impl std::fmt::Debug for LeafResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeafResolver")
            .field("fallback", &self.fallback)
            .field("cached", &self.leaves.lock().map(|g| g.len()).unwrap_or(0))
            .finish()
    }
}

impl LeafResolver {
    fn leaf_for(&self, hostname: &str) -> Result<Arc<CertifiedKey>, rustls::Error> {
        if let Some(cert) = self
            .leaves
            .lock()
            .ok()
            .and_then(|g| g.get(hostname).cloned())
        {
            return Ok(cert);
        }
        let key =
            KeyPair::generate().map_err(|e| rustls::Error::General(format!("leaf keygen: {e}")))?;
        let params = CertificateParams::new(vec![hostname.to_string()])
            .map_err(|e| rustls::Error::General(format!("leaf params: {e}")))?;
        let cert = {
            let issuer = self
                .issuer
                .lock()
                .map_err(|_| rustls::Error::General("issuer lock".into()))?;
            params
                .signed_by(&key, &*issuer)
                .map_err(|e| rustls::Error::General(format!("leaf sign: {e}")))?
        };
        let der = CertificateDer::from(cert.der().to_vec());
        let certified = Arc::new(CertifiedKey {
            key: Arc::new(RcgenSigner { key: Arc::new(key) }),
            cert: vec![der],
            ocsp: None,
        });
        if let Ok(mut g) = self.leaves.lock() {
            g.insert(hostname.to_string(), Arc::clone(&certified));
        }
        Ok(certified)
    }
}

impl ResolvesServerCert for LeafResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name().unwrap_or(&self.fallback);
        self.leaf_for(host).ok()
    }
}

// ---------- MITM context ----------

/// MITM state: CA issuer + upstream trust roots + client config.
/// The server config is built per CONNECT so leaf SANs match the target.
#[derive(Clone)]
pub struct Mitm {
    issuer: Arc<Mutex<rcgen::Issuer<'static, KeyPair>>>,
    leaves: Arc<Mutex<HashMap<String, Arc<CertifiedKey>>>>,
    client_config: Arc<rustls::ClientConfig>,
}

impl Mitm {
    /// Build from a CA bundle plus optional extra upstream root certs.
    /// `upstream_extra` are DER certs appended to the web roots (used by
    /// tests whose origin is signed by the same local CA).
    pub fn new(ca: &CaBundle, upstream_extra: &[CertificateDer<'_>]) -> Result<Self, ProxyError> {
        let ca_key = KeyPair::from_pem(&ca.key_pem)
            .map_err(|e| ProxyError::Msg(format!("ca key load: {e}")))?;
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.cert_pem, ca_key)
            .map_err(|e| ProxyError::Msg(format!("ca issuer load: {e}")))?;

        let provider = rustls::crypto::ring::default_provider();
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in upstream_extra {
            roots
                .add(der.clone())
                .map_err(|e| ProxyError::Msg(format!("upstream root: {e}")))?;
        }
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| ProxyError::Msg(format!("tls versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client_config = client_config;
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(Self {
            issuer: Arc::new(Mutex::new(issuer)),
            leaves: Arc::new(Mutex::new(HashMap::new())),
            client_config: Arc::new(client_config),
        })
    }

    /// Build the per-CONNECT server config whose leaf fallback is the
    /// CONNECT target hostname.
    fn server_config_for(&self, fallback_host: &str) -> Result<ServerConfig, ProxyError> {
        let provider = rustls::crypto::ring::default_provider();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| ProxyError::Msg(format!("tls versions: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(LeafResolver {
                issuer: Arc::clone(&self.issuer),
                leaves: Arc::clone(&self.leaves),
                fallback: fallback_host.to_string(),
            }));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

/// Serve the proxy with MITM on loopback. Clients must trust the CA
/// (see `ca init` output); the proxy verifies upstreams with web roots.
pub async fn serve_proxy_mitm(port: u16, mitm: Mitm) -> Result<(), ProxyError> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    tracing::info!(port, "owsap-proxy listening (MITM enabled)");
    loop {
        let (client, _) = listener.accept().await?;
        let mitm = mitm.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_mitm_client(client, &mitm).await {
                tracing::warn!(error = %e, "mitm connection error");
            }
        });
    }
}

pub async fn handle_mitm_client(mut client: TcpStream, mitm: &Mitm) -> Result<(), ProxyError> {
    // Peek the first chunk to decide HTTP vs CONNECT.
    let mut buf = vec![0u8; 65536];
    let n = client.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    let first_line = head.lines().next().unwrap_or("").trim().to_string();
    if first_line.to_ascii_uppercase().starts_with("CONNECT ") {
        let target = first_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| ProxyError::Msg("CONNECT missing authority".into()))?
            .to_string();
        let (host, port) = split_authority(&target)
            .ok_or_else(|| ProxyError::Msg(format!("CONNECT bad authority: {target}")))?;

        // Answer the CONNECT, then terminate TLS from the client.
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let acceptor =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client);
        let accepted = acceptor
            .await
            .map_err(|e| ProxyError::Msg(format!("tls accept: {e}")))?;
        let mut tls_client = accepted
            .into_stream(Arc::new(mitm.server_config_for(&host)?))
            .await
            .map_err(|e| ProxyError::Msg(format!("tls handshake: {e}")))?;

        // Read the decrypted request (single chunk, like the HTTP path).
        let mut req_buf = vec![0u8; 65536];
        let rn = tls_client.read(&mut req_buf).await?;
        if rn == 0 {
            return Ok(());
        }
        let req_text = String::from_utf8_lossy(&req_buf[..rn]).to_string();
        let request_line = req_text.lines().next().unwrap_or("").to_string();
        let req_headers: Vec<String> = req_text
            .lines()
            .skip(1)
            .take_while(|l| !l.is_empty())
            .map(|s| s.to_string())
            .collect();

        // Forward upstream over TLS.
        let upstream_tcp = TcpStream::connect((&*host, port)).await?;
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| ProxyError::Msg(format!("server name: {e}")))?;
        let connector = tokio_rustls::client::TlsConnector::from(mitm.client_config.clone());
        let mut upstream = connector
            .connect(server_name, upstream_tcp)
            .await
            .map_err(|e| ProxyError::Msg(format!("upstream tls: {e}")))?;

        // Rewrite to origin-form when the client sent absolute-form.
        let forward = rewrite_origin_form(&req_text, &host, port);
        upstream.write_all(forward.as_bytes()).await?;

        // Relay one response chunk back to the client.
        let mut resp_buf = vec![0u8; 65536];
        let resp_n = upstream.read(&mut resp_buf).await?;
        if resp_n > 0 {
            tls_client.write_all(&resp_buf[..resp_n]).await?;
        }
        let resp_text = String::from_utf8_lossy(&resp_buf[..resp_n]).to_string();
        crate::record_flow_with_scheme(&request_line, &req_headers, &target, "https", &resp_text);
        // Clean TLS shutdown so clients see close_notify, not abrupt EOF.
        let _ = upstream.shutdown().await;
        let _ = tls_client.shutdown().await;
        Ok(())
    } else {
        // Non-CONNECT: hand the already-read bytes to the plain HTTP handler.
        crate::handle_plain_bytes(&mut client, &buf[..n]).await
    }
}

fn split_authority(target: &str) -> Option<(String, u16)> {
    let (host, port) = target.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    (!host.is_empty()).then(|| (host.to_string(), port))
}

/// Convert `GET https://host/path HTTP/1.1` to origin-form for upstream.
fn rewrite_origin_form(request: &str, host: &str, _port: u16) -> String {
    let mut lines = request.split_inclusive("\r\n");
    let Some(first) = lines.next() else {
        return request.to_string();
    };
    let mut parts = first.split_whitespace();
    let (method, target, version) = match (parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v)) => (m, t, v),
        _ => return request.to_string(),
    };
    let origin = format!("https://{host}");
    let path = target.strip_prefix(&origin).unwrap_or(target).to_string();
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    format!("{method} {path} {version}\r\n{}", lines.collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_roundtrip() {
        let bundle = generate_ca().expect("ca");
        let dir = std::env::temp_dir().join("owsap-ca-test");
        save_ca(&dir, &bundle).expect("save");
        let loaded = load_ca(&dir).expect("load");
        assert_eq!(loaded.cert_der, bundle.cert_der);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mitm_builds() {
        let bundle = generate_ca().expect("ca");
        assert!(Mitm::new(&bundle, &[]).is_ok());
    }

    #[test]
    fn origin_form_rewrite() {
        let req = "GET https://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let out = rewrite_origin_form(req, "example.com", 443);
        assert!(out.starts_with("GET /a?b=1 HTTP/1.1\r\n"));
        assert!(out.contains("Host: example.com"));
    }

    /// Full CONNECT→TLS→HTTP round trip through the MITM against a local
    /// TLS origin signed by the same CA. Proves leaf minting, TLS
    /// termination, upstream verification and response relay.
    #[tokio::test]
    async fn connect_mitm_intercepts_https_flow() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let ca = generate_ca().expect("ca");
        let ca_dir = std::env::temp_dir().join(format!(
            "owsap-mitm-e2e-ca-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&ca_dir);
        save_ca(&ca_dir, &ca).expect("save ca");
        let ca_path = ca_dir.join("ca.pem");
        std::env::set_var("OWSAP_CA", &ca_path);
        let ca_cert = CertificateDer::from(ca.cert_der.clone());
        let mitm = Mitm::new(&ca, std::slice::from_ref(&ca_cert)).expect("mitm");

        // Origin: TLS server with a CA-signed leaf for 127.0.0.1.
        let ca_key = KeyPair::from_pem(&ca.key_pem).expect("ca key");
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.cert_pem, ca_key).expect("issuer");
        let resolver = Arc::new(LeafResolver {
            issuer: Arc::new(Mutex::new(issuer)),
            leaves: Arc::new(Mutex::new(std::collections::HashMap::new())),
            fallback: "127.0.0.1".to_string(),
        });
        let mut origin_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
        origin_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let origin_config = Arc::new(origin_config);

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
        let origin_addr = origin_listener.local_addr().expect("origin addr");
        let ocfg = Arc::clone(&origin_config);
        tokio::spawn(async move {
            while let Ok((stream, _)) = origin_listener.accept().await {
                let oc = Arc::clone(&ocfg);
                tokio::spawn(async move {
                    let mut tls = match tokio_rustls::server::TlsAcceptor::from(oc)
                        .accept(stream)
                        .await
                    {
                        Ok(t) => t,
                        Err(_) => return,
                    };
                    let mut buf = vec![0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nServer: test-origin\r\nContent-Length: 5\r\n\r\nhello",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        // Proxy listener.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
        let mitm2 = mitm.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = proxy_listener.accept().await {
                let m = mitm2.clone();
                tokio::spawn(async move {
                    let _ = handle_mitm_client(client, &m).await;
                });
            }
        });

        // Client: CONNECT + TLS handshake trusting only our CA.
        let mut client = TcpStream::connect(proxy_addr)
            .await
            .expect("client connect");
        client
            .write_all(
                format!("CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .expect("write connect");
        let mut buf = vec![0u8; 1024];
        let n = client.read(&mut buf).await.expect("read connect resp");
        let head = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(head.contains("200"), "CONNECT established: {head}");

        let mut roots = RootCertStore::empty();
        roots.add(ca_cert).expect("add ca root");
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::client::TlsConnector::from(Arc::new(client_cfg));
        let server_name =
            rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).expect("sni");
        let mut tls = connector
            .connect(server_name, client)
            .await
            .expect("client handshake");
        tls.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("write get");
        let mut resp = Vec::new();
        let mut chunk = vec![0u8; 4096];
        for _ in 0..3 {
            match tls.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => resp.extend_from_slice(&chunk[..n]),
            }
            if resp.windows(11).any(|w| w == b"HTTP/1.1 200") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(
            text.contains("200 OK") && text.contains("hello"),
            "origin response relayed: {text}"
        );

        // The decrypted exchange is persisted with enough context to replay
        // it as an HTTPS target instead of a downgraded HTTP URL.
        let target_host = origin_addr.to_string();
        let mut captured = None;
        for _ in 0..100 {
            if let Ok(ids) = crate::list_flows() {
                for id in ids {
                    if let Ok(flow) = crate::load_flow(&id) {
                        if flow.host == target_host && flow.request_line.starts_with("GET / ") {
                            captured = Some(flow);
                            break;
                        }
                    }
                }
            }
            if captured.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let captured = captured.expect("MITM flow persisted");
        assert_eq!(captured.scheme.as_deref(), Some("https"));
        let replay_url = crate::flow_to_target_url(&captured).unwrap();
        assert_eq!(replay_url, format!("https://{origin_addr}/"));

        // Replay the captured HTTPS flow through the scanner's flow API.
        // This is the same code path used by `owsap scan flow <flow-id>`.
        let report = owsap_scan_lib::scan_flow_url(
            &replay_url,
            &owsap_scan_lib::ScanOptions {
                allow_private: true,
                ..Default::default()
            },
        )
        .await
        .expect("scan flow replay");
        std::env::remove_var("OWSAP_CA");
        let _ = std::fs::remove_dir_all(&ca_dir);
        assert_eq!(report.meta.target, replay_url);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.check_id.as_deref() == Some("CHK-HDR-CSP")),
            "replayed HTTPS scan findings: {:?}",
            report.findings
        );
    }
}
