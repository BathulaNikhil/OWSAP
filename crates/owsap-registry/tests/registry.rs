use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use owsap_registry::*;
use owsap_test_support::MockServer;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const PLATFORM: &str = "linux-x86_64";
static SEQ: AtomicUsize = AtomicUsize::new(0);

struct Signer {
    pair: Ed25519KeyPair,
}

impl Signer {
    fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self {
            pair: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
        }
    }
    fn public_hex(&self) -> String {
        hex::encode(self.pair.public_key().as_ref())
    }
    fn sign(&self, name: &str, version: &str, bytes: &[u8]) -> (String, String) {
        let sha = hex::encode(Sha256::digest(bytes));
        let sig = self.pair.sign(&signing_message(name, version, &sha));
        (sha, hex::encode(sig.as_ref()))
    }
}

#[derive(Clone)]
struct Reg {
    index: Arc<Value>,
    files: Arc<HashMap<String, Vec<u8>>>,
}

async fn index(State(r): State<Reg>) -> Json<Value> {
    Json((*r.index).clone())
}

async fn file(State(r): State<Reg>, AxPath(f): AxPath<String>) -> impl IntoResponse {
    match r.files.get(&f) {
        Some(b) => (StatusCode::OK, b.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn serve(index_json: Value, files: Vec<(&str, Vec<u8>)>) -> MockServer {
    let reg = Reg {
        index: Arc::new(index_json),
        files: Arc::new(files.into_iter().map(|(k, v)| (k.to_string(), v)).collect()),
    };
    let app = Router::new()
        .route("/index.json", get(index))
        .route("/files/{f}", get(file))
        .with_state(reg);
    MockServer::spawn(app).await
}

fn entry(name: &str, version: &str, url: &str, sha: &str, sig: &str) -> Value {
    json!({
        "name": name, "version": version, "description": format!("{name} plugin"),
        "artifacts": { PLATFORM: { "url": url, "sha256": sha, "signature": sig } }
    })
}

fn cfg(srv: &MockServer, keys: Vec<String>) -> RegistryConfig {
    let dir = std::env::temp_dir().join(format!(
        "owsap-reg-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut c = RegistryConfig::new(format!("http://{}/", srv.addr), keys);
    c.allow_private = true;
    c.platform = PLATFORM.into();
    c.install_dir = dir;
    c
}

fn cleanup(c: &RegistryConfig) {
    let _ = std::fs::remove_dir_all(&c.install_dir);
}

fn nothing_installed(c: &RegistryConfig) -> bool {
    installed(&c.install_dir).unwrap().is_empty()
}

#[tokio::test]
async fn search_filters_and_prefers_latest() {
    let idx = json!({ "plugins": [
        entry("alpha", "1.2.0", "files/a", "x", "x"),
        entry("alpha", "1.10.0", "files/a", "x", "x"),
        entry("beta", "0.1.0", "files/b", "x", "x"),
    ]});
    let srv = serve(idx, vec![]).await;
    let c = cfg(&srv, vec![]);
    let all = search(&c, "").await.unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].version, "1.10.0", "numeric version ordering");
    let only_beta = search(&c, "BET").await.unwrap();
    assert_eq!(only_beta.len(), 1);
    assert_eq!(only_beta[0].name, "beta");
}

#[tokio::test]
async fn install_verifies_records_and_never_loads() {
    let signer = Signer::new();
    let bytes = b"not-a-real-library".to_vec();
    let (sha, sig) = signer.sign("example", "1.0.0", &bytes);
    let srv = serve(
        json!({ "plugins": [entry("example", "1.0.0", "files/example.so", &sha, &sig)] }),
        vec![("example.so", bytes.clone())],
    )
    .await;
    let c = cfg(&srv, vec![signer.public_hex()]);

    let rec = install(&c, "example", None).await.unwrap();
    assert_eq!(rec.sha256, sha);
    assert_eq!(std::fs::read(&rec.path).unwrap(), bytes);
    assert_eq!(installed(&c.install_dir).unwrap(), vec![rec.clone()]);
    assert_eq!(verified_path(&c.install_dir, "example").unwrap(), rec.path);

    // Tampering after install is detected before load.
    std::fs::write(&rec.path, b"evil").unwrap();
    assert!(matches!(
        verified_path(&c.install_dir, "example"),
        Err(RegistryError::Tampered(_))
    ));

    remove(&c.install_dir, "example").unwrap();
    assert!(nothing_installed(&c));
    assert!(matches!(
        remove(&c.install_dir, "example"),
        Err(RegistryError::NotInstalled(_))
    ));
    assert!(matches!(
        verified_path(&c.install_dir, "example"),
        Err(RegistryError::NotInstalled(_))
    ));
    cleanup(&c);
}

#[tokio::test]
async fn refuses_without_trusted_keys() {
    let srv = serve(json!({ "plugins": [] }), vec![]).await;
    let c = cfg(&srv, vec![]);
    assert!(matches!(
        install(&c, "x", None).await,
        Err(RegistryError::NoTrustedKeys)
    ));
    let bad = cfg(&srv, vec!["zz".into()]);
    assert!(matches!(
        install(&bad, "x", None).await,
        Err(RegistryError::BadKey(_))
    ));
    let short = cfg(&srv, vec!["abcd".into()]);
    assert!(matches!(
        install(&short, "x", None).await,
        Err(RegistryError::BadKey(_))
    ));
}

#[tokio::test]
async fn rejects_signature_from_untrusted_key_and_writes_nothing() {
    let attacker = Signer::new();
    let trusted = Signer::new();
    let bytes = b"payload".to_vec();
    let (sha, sig) = attacker.sign("example", "1.0.0", &bytes);
    let srv = serve(
        json!({ "plugins": [entry("example", "1.0.0", "files/p", &sha, &sig)] }),
        vec![("p", bytes)],
    )
    .await;
    let c = cfg(&srv, vec![trusted.public_hex()]);
    assert!(matches!(
        install(&c, "example", None).await,
        Err(RegistryError::BadSignature)
    ));
    assert!(nothing_installed(&c));
    assert!(!c.install_dir.join("example").exists());
}

#[tokio::test]
async fn signature_is_bound_to_name_and_version() {
    // A valid signature for plugin "other" must not install as "example".
    let signer = Signer::new();
    let bytes = b"payload".to_vec();
    let (sha, sig) = signer.sign("other", "1.0.0", &bytes);
    let srv = serve(
        json!({ "plugins": [entry("example", "1.0.0", "files/p", &sha, &sig)] }),
        vec![("p", bytes)],
    )
    .await;
    let c = cfg(&srv, vec![signer.public_hex()]);
    assert!(matches!(
        install(&c, "example", None).await,
        Err(RegistryError::BadSignature)
    ));
    assert!(nothing_installed(&c));
}

#[tokio::test]
async fn rejects_hash_mismatch() {
    let signer = Signer::new();
    let claimed = b"what-the-index-claims".to_vec();
    let (sha, sig) = signer.sign("example", "1.0.0", &claimed);
    let srv = serve(
        json!({ "plugins": [entry("example", "1.0.0", "files/p", &sha, &sig)] }),
        vec![("p", b"different-bytes".to_vec())],
    )
    .await;
    let c = cfg(&srv, vec![signer.public_hex()]);
    assert!(matches!(
        install(&c, "example", None).await,
        Err(RegistryError::HashMismatch { .. })
    ));
    assert!(nothing_installed(&c));
}

#[tokio::test]
async fn rejects_path_traversal_names_and_cross_origin_urls() {
    let signer = Signer::new();
    let bytes = b"payload".to_vec();
    let (sha, sig) = signer.sign("../evil", "1.0.0", &bytes);
    let (sha2, sig2) = signer.sign("example", "1.0.0", &bytes);
    let srv = serve(
        json!({ "plugins": [
            entry("../evil", "1.0.0", "files/p", &sha, &sig),
            entry("example", "1.0.0", "http://203.0.113.9/p", &sha2, &sig2),
        ]}),
        vec![("p", bytes)],
    )
    .await;
    let c = cfg(&srv, vec![signer.public_hex()]);
    assert!(matches!(
        install(&c, "../evil", None).await,
        Err(RegistryError::BadName(_))
    ));
    assert!(matches!(
        install(&c, "example", None).await,
        Err(RegistryError::CrossOrigin)
    ));
    assert!(nothing_installed(&c));
}

#[tokio::test]
async fn enforces_size_limits_and_missing_entries() {
    let signer = Signer::new();
    let bytes = vec![7u8; 4096];
    let (sha, sig) = signer.sign("example", "1.0.0", &bytes);
    let srv = serve(
        json!({ "plugins": [entry("example", "1.0.0", "files/p", &sha, &sig)] }),
        vec![("p", bytes)],
    )
    .await;
    let mut c = cfg(&srv, vec![signer.public_hex()]);
    c.max_artifact_bytes = 1024;
    assert!(matches!(
        install(&c, "example", None).await,
        Err(RegistryError::TooLarge(1024))
    ));
    c.max_artifact_bytes = 1 << 20;
    assert!(matches!(
        install(&c, "ghost", None).await,
        Err(RegistryError::NotFound(_))
    ));
    assert!(matches!(
        install(&c, "example", Some("9.9.9")).await,
        Err(RegistryError::NotFound(_))
    ));
    c.platform = "plan9-mips".into();
    assert!(matches!(
        install(&c, "example", None).await,
        Err(RegistryError::NoArtifact { .. })
    ));
    c.max_index_bytes = 8;
    assert!(matches!(
        search(&c, "").await,
        Err(RegistryError::TooLarge(8))
    ));
}

#[tokio::test]
async fn private_registry_blocked_unless_allowed() {
    let srv = serve(json!({ "plugins": [] }), vec![]).await;
    let mut c = cfg(&srv, vec![Signer::new().public_hex()]);
    c.allow_private = false;
    assert!(matches!(
        search(&c, "").await,
        Err(RegistryError::Blocked(_))
    ));
    let mut bad = c.clone();
    bad.base_url = "not a url".into();
    assert!(matches!(search(&bad, "").await, Err(RegistryError::BadUrl)));
}

#[tokio::test]
async fn reinstall_replaces_record_and_picks_latest() {
    let signer = Signer::new();
    let v1 = b"v1".to_vec();
    let v2 = b"v2-bytes".to_vec();
    let (s1, g1) = signer.sign("example", "1.0.0", &v1);
    let (s2, g2) = signer.sign("example", "1.1.0", &v2);
    let srv = serve(
        json!({ "plugins": [
            entry("example", "1.0.0", "files/v1", &s1, &g1),
            entry("example", "1.1.0", "files/v2", &s2, &g2),
        ]}),
        vec![("v1", v1), ("v2", v2.clone())],
    )
    .await;
    let c = cfg(&srv, vec![signer.public_hex()]);
    let first = install(&c, "example", Some("1.0.0")).await.unwrap();
    assert_eq!(first.version, "1.0.0");
    let latest = install(&c, "example", None).await.unwrap();
    assert_eq!(latest.version, "1.1.0");
    let all = installed(&c.install_dir).unwrap();
    assert_eq!(all.len(), 1, "one record per plugin name");
    assert_eq!(std::fs::read(&all[0].path).unwrap(), v2);
    let _: PathBuf = all[0].path.clone();
    cleanup(&c);
}
