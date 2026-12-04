//! Signed plugin registry client.
//!
//! A registry is any static HTTPS origin serving `index.json`:
//!
//! ```json
//! { "plugins": [{
//!     "name": "example", "version": "1.2.0", "description": "...",
//!     "artifacts": { "linux-x86_64": {
//!         "url": "example-1.2.0.so",      // relative, same origin
//!         "sha256": "<hex>",
//!         "signature": "<hex ed25519>" } } }] }
//! ```
//!
//! Trust model:
//! - Installs require at least one **explicitly configured** ed25519
//!   public key (`plugin_trusted_keys`); there is no built-in key and no
//!   default registry.
//! - The signature covers `owsap-plugin:v1|name|version|sha256`
//!   ([`signing_message`]), so an artifact cannot be swapped between
//!   plugin names or versions.
//! - Artifact URLs must be same-origin as the registry, pass the scanner's
//!   SSRF gate, are size-capped and fetched without following redirects.
//! - Installing never loads or runs code. Installed plugins are recorded
//!   in `installed.json` and are only loaded when the user passes
//!   `--trust-plugin <name>`; [`verified_path`] re-hashes the file first so
//!   post-install tampering is detected.

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use url::Url;

const INSTALLED_FILE: &str = "installed.json";
const DEFAULT_MAX_INDEX: usize = 1024 * 1024;
const DEFAULT_MAX_ARTIFACT: usize = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("invalid registry url")]
    BadUrl,
    #[error("registry request blocked: {0}")]
    Blocked(String),
    #[error("registry request failed: {0}")]
    Request(String),
    #[error("registry returned HTTP {0}")]
    Status(u16),
    #[error("registry response exceeds {0} bytes")]
    TooLarge(usize),
    #[error("invalid registry index: {0}")]
    BadIndex(String),
    #[error("no trusted plugin keys configured (set plugin_trusted_keys); refusing to install")]
    NoTrustedKeys,
    #[error("invalid trusted key: {0}")]
    BadKey(String),
    #[error("plugin '{0}' not found in registry")]
    NotFound(String),
    #[error("plugin '{name}' has no artifact for platform '{platform}'")]
    NoArtifact { name: String, platform: String },
    #[error("invalid plugin name or version: {0}")]
    BadName(String),
    #[error("artifact url must be same-origin as the registry")]
    CrossOrigin,
    #[error("artifact sha256 mismatch (expected {expected}, got {actual})")]
    HashMismatch { expected: String, actual: String },
    #[error("signature verification failed: no trusted key signed this artifact")]
    BadSignature,
    #[error("plugin '{0}' is not installed")]
    NotInstalled(String),
    #[error("installed plugin '{0}' was modified after install (sha256 mismatch)")]
    Tampered(String),
    #[error("registry store I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("registry store corrupt: {0}")]
    Json(#[from] serde_json::Error),
}

/// Client settings.
#[derive(Debug, Clone)]
pub struct RegistryConfig {
    pub base_url: String,
    /// Hex-encoded 32-byte ed25519 public keys.
    pub trusted_keys: Vec<String>,
    /// Allow loopback/private registries (tests, internal mirrors).
    pub allow_private: bool,
    /// `<os>-<arch>` key into each entry's `artifacts` map.
    pub platform: String,
    pub install_dir: PathBuf,
    pub max_index_bytes: usize,
    pub max_artifact_bytes: usize,
}

impl RegistryConfig {
    pub fn new(base_url: impl Into<String>, trusted_keys: Vec<String>) -> Self {
        Self {
            base_url: base_url.into(),
            trusted_keys,
            allow_private: false,
            platform: current_platform(),
            install_dir: default_install_dir(),
            max_index_bytes: DEFAULT_MAX_INDEX,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT,
        }
    }
}

/// `<os>-<arch>` of the running binary, e.g. `linux-x86_64`.
pub fn current_platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Default install directory (relative to the working directory).
pub fn default_install_dir() -> PathBuf {
    PathBuf::from(".owsap").join("plugins")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    /// Relative to the registry base URL (must stay same-origin).
    pub url: String,
    pub sha256: String,
    /// Hex ed25519 signature over [`signing_message`].
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexEntry {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, Artifact>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Index {
    #[serde(default)]
    pub plugins: Vec<IndexEntry>,
}

/// One locally installed (verified, not yet trusted-to-run) plugin.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledPlugin {
    pub name: String,
    pub version: String,
    pub sha256: String,
    /// First 16 hex of sha256(public key) that signed the artifact.
    pub key_id: String,
    pub path: PathBuf,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct InstalledFile {
    #[serde(default)]
    plugins: Vec<InstalledPlugin>,
}

/// The exact bytes a publisher signs.
pub fn signing_message(name: &str, version: &str, sha256_hex: &str) -> Vec<u8> {
    format!("owsap-plugin:v1|{name}|{version}|{sha256_hex}").into_bytes()
}

fn valid_ident(s: &str, allow_dot: bool) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.contains("..")
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || (allow_dot && c == '.'))
}

fn validate_name(name: &str, version: &str) -> Result<(), RegistryError> {
    if valid_ident(name, false) && valid_ident(version, true) {
        Ok(())
    } else {
        Err(RegistryError::BadName(format!("{name}@{version}")))
    }
}

fn parse_version(v: &str) -> Vec<u64> {
    v.split('.')
        .map(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .unwrap_or(0)
        })
        .collect()
}

fn base_url(cfg: &RegistryConfig) -> Result<Url, RegistryError> {
    let mut s = cfg.base_url.clone();
    if !s.ends_with('/') {
        s.push('/');
    }
    let url = Url::parse(&s).map_err(|_| RegistryError::BadUrl)?;
    owsap_http::validate_url(&url, cfg.allow_private)
        .map_err(|e| RegistryError::Blocked(e.to_string()))?;
    Ok(url)
}

fn client() -> Result<reqwest::Client, RegistryError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("OWSAP-Registry/1.0")
        .build()
        .map_err(|e| RegistryError::Request(e.without_url().to_string()))
}

/// GET with a hard size cap enforced while streaming.
async fn get_limited(url: &Url, max: usize) -> Result<Vec<u8>, RegistryError> {
    let mut resp = client()?
        .get(url.clone())
        .send()
        .await
        .map_err(|e| RegistryError::Request(e.without_url().to_string()))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(RegistryError::Status(status));
    }
    if resp.content_length().is_some_and(|l| l > max as u64) {
        return Err(RegistryError::TooLarge(max));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| RegistryError::Request(e.without_url().to_string()))?
    {
        if body.len() + chunk.len() > max {
            return Err(RegistryError::TooLarge(max));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Fetch and parse the registry index.
pub async fn fetch_index(cfg: &RegistryConfig) -> Result<Index, RegistryError> {
    let base = base_url(cfg)?;
    let url = base.join("index.json").map_err(|_| RegistryError::BadUrl)?;
    let body = get_limited(&url, cfg.max_index_bytes).await?;
    serde_json::from_slice(&body).map_err(|e| RegistryError::BadIndex(e.to_string()))
}

/// Index entries whose name or description contains `query`
/// (case-insensitive; empty query lists everything).
pub async fn search(cfg: &RegistryConfig, query: &str) -> Result<Vec<IndexEntry>, RegistryError> {
    let q = query.to_ascii_lowercase();
    let mut hits: Vec<IndexEntry> = fetch_index(cfg)
        .await?
        .plugins
        .into_iter()
        .filter(|p| {
            q.is_empty()
                || p.name.to_ascii_lowercase().contains(&q)
                || p.description.to_ascii_lowercase().contains(&q)
        })
        .collect();
    hits.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| parse_version(&b.version).cmp(&parse_version(&a.version)))
    });
    Ok(hits)
}

fn parse_keys(keys: &[String]) -> Result<Vec<Vec<u8>>, RegistryError> {
    if keys.is_empty() {
        return Err(RegistryError::NoTrustedKeys);
    }
    keys.iter()
        .map(|k| {
            let bytes =
                hex::decode(k.trim()).map_err(|_| RegistryError::BadKey("not valid hex".into()))?;
            if bytes.len() != 32 {
                return Err(RegistryError::BadKey("expected 32-byte ed25519 key".into()));
            }
            Ok(bytes)
        })
        .collect()
}

fn key_id(public_key: &[u8]) -> String {
    hex::encode(&Sha256::digest(public_key)[..8])
}

/// Returns the id of the first trusted key whose signature verifies.
fn verify_signature(keys: &[Vec<u8>], message: &[u8], signature_hex: &str) -> Option<String> {
    let sig = hex::decode(signature_hex.trim()).ok()?;
    keys.iter().find_map(|k| {
        UnparsedPublicKey::new(&ED25519, k)
            .verify(message, &sig)
            .ok()
            .map(|_| key_id(k))
    })
}

fn lib_extension(platform: &str) -> &'static str {
    if platform.starts_with("windows") {
        "dll"
    } else if platform.starts_with("macos") {
        "dylib"
    } else {
        "so"
    }
}

fn read_installed(dir: &Path) -> Result<InstalledFile, RegistryError> {
    let path = dir.join(INSTALLED_FILE);
    if !path.exists() {
        return Ok(InstalledFile::default());
    }
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

fn write_installed(dir: &Path, f: &InstalledFile) -> Result<(), RegistryError> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{INSTALLED_FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_string_pretty(f)?)?;
    std::fs::rename(&tmp, dir.join(INSTALLED_FILE))?;
    Ok(())
}

/// Download, verify (sha256 + signature) and record a plugin. Nothing is
/// written to disk unless every check passes, and nothing is loaded.
pub async fn install(
    cfg: &RegistryConfig,
    name: &str,
    version: Option<&str>,
) -> Result<InstalledPlugin, RegistryError> {
    let keys = parse_keys(&cfg.trusted_keys)?;
    let index = fetch_index(cfg).await?;
    let entry = index
        .plugins
        .iter()
        .filter(|p| p.name == name && version.is_none_or(|v| p.version == v))
        .max_by_key(|p| parse_version(&p.version))
        .ok_or_else(|| RegistryError::NotFound(name.to_string()))?;
    // Names come from an untrusted index: validate before touching paths.
    validate_name(&entry.name, &entry.version)?;
    let artifact = entry
        .artifacts
        .get(&cfg.platform)
        .ok_or_else(|| RegistryError::NoArtifact {
            name: name.to_string(),
            platform: cfg.platform.clone(),
        })?;
    let expected = artifact.sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(RegistryError::BadIndex("malformed sha256".into()));
    }

    let base = base_url(cfg)?;
    let url = base
        .join(&artifact.url)
        .map_err(|_| RegistryError::BadUrl)?;
    if url.origin() != base.origin() {
        return Err(RegistryError::CrossOrigin);
    }
    owsap_http::validate_url(&url, cfg.allow_private)
        .map_err(|e| RegistryError::Blocked(e.to_string()))?;

    let bytes = get_limited(&url, cfg.max_artifact_bytes).await?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if actual != expected {
        return Err(RegistryError::HashMismatch { expected, actual });
    }
    let msg = signing_message(&entry.name, &entry.version, &actual);
    let signer =
        verify_signature(&keys, &msg, &artifact.signature).ok_or(RegistryError::BadSignature)?;

    let dest_dir = cfg.install_dir.join(&entry.name).join(&entry.version);
    std::fs::create_dir_all(&dest_dir)?;
    let path = dest_dir.join(format!("{}.{}", entry.name, lib_extension(&cfg.platform)));
    std::fs::write(&path, &bytes)?;

    let record = InstalledPlugin {
        name: entry.name.clone(),
        version: entry.version.clone(),
        sha256: actual,
        key_id: signer,
        path,
    };
    let mut file = read_installed(&cfg.install_dir)?;
    file.plugins.retain(|p| p.name != record.name);
    file.plugins.push(record.clone());
    file.plugins.sort_by(|a, b| a.name.cmp(&b.name));
    write_installed(&cfg.install_dir, &file)?;
    tracing::info!(name = %record.name, version = %record.version, key = %record.key_id, "plugin installed (not trusted to run until --trust-plugin)");
    Ok(record)
}

/// All installed plugins.
pub fn installed(dir: &Path) -> Result<Vec<InstalledPlugin>, RegistryError> {
    Ok(read_installed(dir)?.plugins)
}

/// Remove an installed plugin (record and files).
pub fn remove(dir: &Path, name: &str) -> Result<(), RegistryError> {
    let mut file = read_installed(dir)?;
    let before = file.plugins.len();
    file.plugins.retain(|p| p.name != name);
    if file.plugins.len() == before {
        return Err(RegistryError::NotInstalled(name.to_string()));
    }
    write_installed(dir, &file)?;
    // `name` was validated at install time; guard anyway before deleting.
    if valid_ident(name, false) {
        let _ = std::fs::remove_dir_all(dir.join(name));
    }
    Ok(())
}

/// Path of an installed plugin after re-hashing the file against the
/// recorded sha256. Call this immediately before loading.
pub fn verified_path(dir: &Path, name: &str) -> Result<PathBuf, RegistryError> {
    let rec = read_installed(dir)?
        .plugins
        .into_iter()
        .find(|p| p.name == name)
        .ok_or_else(|| RegistryError::NotInstalled(name.to_string()))?;
    let bytes = std::fs::read(&rec.path).map_err(|_| RegistryError::Tampered(name.to_string()))?;
    if hex::encode(Sha256::digest(&bytes)) != rec.sha256 {
        return Err(RegistryError::Tampered(name.to_string()));
    }
    Ok(rec.path)
}
