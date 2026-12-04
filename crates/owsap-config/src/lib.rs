use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("toml parse: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("toml serialize: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwsapConfig {
    #[serde(default)]
    pub project_root: Option<PathBuf>,
    #[serde(default = "default_fail_on")]
    pub fail_on: String,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default = "default_delay")]
    pub request_delay_ms: u64,
    #[serde(default = "default_format")]
    pub report_format: String,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub auth_profiles: Vec<AuthProfileConfig>,
    #[serde(default)]
    pub plugins: Vec<PathBuf>,
    #[serde(default)]
    pub console_token: Option<String>,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_spider_limit")]
    pub spider_limit: usize,
    /// Opt-in GraphQL introspection probe (safe query only).
    #[serde(default)]
    pub allow_graphql: bool,
    /// GraphQL probing mode: off|basic|full (overrides allow_graphql
    /// when set and non-off).
    #[serde(default)]
    pub graphql_mode: Option<String>,
    /// Opt-in gRPC server-reflection discovery.
    #[serde(default)]
    pub grpc_reflection: bool,
    /// Optional plugin registry base URL (`owsap plugin search/add`).
    /// There is no built-in registry.
    #[serde(default)]
    pub plugin_registry: Option<String>,
    /// Hex ed25519 public keys trusted to sign registry plugins. Installs
    /// are refused when this is empty.
    #[serde(default)]
    pub plugin_trusted_keys: Vec<String>,
}

fn default_fail_on() -> String {
    "medium".into()
}
fn default_delay() -> u64 {
    50
}
fn default_format() -> String {
    "text".into()
}
fn default_concurrency() -> usize {
    4
}
fn default_spider_limit() -> usize {
    25
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthProfileConfig {
    pub id: String,
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub cookie: Option<String>,
    /// Path to a Netscape-format cookie jar (curl `-c`). Merged into
    /// `cookie` at auth time; missing files warn instead of failing.
    #[serde(default)]
    pub cookie_jar: Option<PathBuf>,
    /// Form-login flow: URL of the login page. When set, `username` and
    /// `password` must also be set; the scanner performs a real form login
    /// (handling hidden CSRF tokens) and scans the authenticated area.
    #[serde(default)]
    pub login_url: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// Form field names; defaults are `username` / `password`.
    #[serde(default)]
    pub username_field: Option<String>,
    #[serde(default)]
    pub password_field: Option<String>,
    /// Additional form-login steps (multi-step/MFA-style flows). Each step
    /// posts to its own URL and may override credentials or field names;
    /// missing step credentials fall back to the profile credentials.
    #[serde(default)]
    pub multi_steps: Vec<LoginStepConfig>,
    #[serde(default)]
    pub basic_user: Option<String>,
    #[serde(default)]
    pub basic_pass: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginStepConfig {
    pub url: String,
    #[serde(default)]
    pub username_field: Option<String>,
    #[serde(default)]
    pub password_field: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl Default for OwsapConfig {
    fn default() -> Self {
        Self {
            project_root: None,
            fail_on: default_fail_on(),
            allow_private: false,
            request_delay_ms: default_delay(),
            report_format: default_format(),
            targets: Vec::new(),
            auth_profiles: Vec::new(),
            plugins: Vec::new(),
            console_token: None,
            concurrency: default_concurrency(),
            spider_limit: default_spider_limit(),
            allow_graphql: false,
            graphql_mode: None,
            grpc_reflection: false,
            plugin_registry: None,
            plugin_trusted_keys: Vec::new(),
        }
    }
}

impl OwsapConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !matches!(
            self.fail_on.to_ascii_lowercase().as_str(),
            "critical" | "high" | "medium" | "low" | "info"
        ) {
            return Err(ConfigError::Invalid(format!(
                "fail_on must be a severity, got {}",
                self.fail_on
            )));
        }
        if !matches!(
            self.report_format.to_ascii_lowercase().as_str(),
            "text" | "json" | "markdown" | "md" | "sarif"
        ) {
            return Err(ConfigError::Invalid(format!(
                "report_format invalid: {}",
                self.report_format
            )));
        }
        if self.concurrency == 0 {
            return Err(ConfigError::Invalid("concurrency must be >= 1".into()));
        }
        for p in &self.auth_profiles {
            if p.id.trim().is_empty() {
                return Err(ConfigError::Invalid("auth profile id empty".into()));
            }
            if p.login_url.is_some() && (p.username.is_none() || p.password.is_none()) {
                return Err(ConfigError::Invalid(format!(
                    "auth profile {}: login_url requires username and password",
                    p.id
                )));
            }
            for step in &p.multi_steps {
                if step.url.trim().is_empty() {
                    return Err(ConfigError::Invalid(format!(
                        "auth profile {}: multi-step login URL is empty",
                        p.id
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn auth_profile(&self, id: &str) -> Option<&AuthProfileConfig> {
        self.auth_profiles.iter().find(|p| p.id == id)
    }
}

pub fn config_paths() -> Vec<PathBuf> {
    vec![
        PathBuf::from("owsap.toml"),
        PathBuf::from(".owsap").join("config.toml"),
    ]
}

pub fn load_config() -> Result<OwsapConfig, ConfigError> {
    for path in config_paths() {
        if path.exists() {
            return load_config_from(&path);
        }
    }
    Ok(OwsapConfig::default())
}

pub fn load_config_from(path: &Path) -> Result<OwsapConfig, ConfigError> {
    let text = fs::read_to_string(path)?;
    let cfg: OwsapConfig = toml::from_str(&text)?;
    cfg.validate()?;
    Ok(cfg)
}

pub fn write_default_config(path: &Path) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let sample = OwsapConfig {
        targets: vec!["https://example.com".into()],
        ..OwsapConfig::default()
    };
    let body = toml::to_string_pretty(&sample)?;
    fs::write(path, body)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_validates() {
        OwsapConfig::default().validate().unwrap();
    }

    #[test]
    fn rejects_bad_fail_on() {
        let c = OwsapConfig {
            fail_on: "nope".into(),
            ..OwsapConfig::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn parses_multi_step_auth_profile() {
        let text = r#"
[[auth_profiles]]
id = "multi"
login_url = "https://example.test/login"
username = "alice"
password = "secret"
[[auth_profiles.multi_steps]]
url = "https://example.test/confirm"
username_field = "confirm_user"
password_field = "confirm_pass"
username = "ops"
password = "second-secret"
"#;
        let cfg: OwsapConfig = toml::from_str(text).expect("parse auth profile");
        cfg.validate().expect("validate auth profile");
        let profile = cfg.auth_profile("multi").expect("profile");
        assert_eq!(profile.multi_steps.len(), 1);
        assert_eq!(
            profile.multi_steps[0].username_field.as_deref(),
            Some("confirm_user")
        );
        assert_eq!(profile.multi_steps[0].username.as_deref(), Some("ops"));
    }

    #[test]
    fn rejects_empty_multi_step_url() {
        let text = r#"
[[auth_profiles]]
id = "bad"
login_url = "https://example.test/login"
username = "alice"
password = "secret"
[[auth_profiles.multi_steps]]
url = ""
"#;
        let cfg: OwsapConfig = toml::from_str(text).expect("parse auth profile");
        assert!(cfg.validate().is_err());
    }
}
