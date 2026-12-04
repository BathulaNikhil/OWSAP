//! Defensive HTTP client with SSRF controls for assessment tooling.

use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;
use thiserror::Error;
use url::Url;

pub mod graphql;
pub mod grpc;
pub mod ws;

const DEFAULT_MAX_BODY: usize = 512_000;
const DEFAULT_TIMEOUT_SECS: u64 = 15;
const DEFAULT_MAX_REDIRECTS: usize = 5;

#[derive(Debug, Error)]
pub enum HttpError {
    #[error("invalid url: {0}")]
    Url(#[from] url::ParseError),
    #[error("request failed: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("ssrf blocked: {0}")]
    Ssrf(String),
    #[error("unsupported scheme: {0}")]
    Scheme(String),
    #[error("invalid HTTP method: {0}")]
    Method(String),
    #[error("client build failed: {0}")]
    Build(String),
}

#[derive(Debug, Clone, Default)]
pub struct AuthProfile {
    pub headers: Vec<(String, String)>,
    pub cookie: Option<String>,
    pub basic: Option<(String, String)>,
}

impl AuthProfile {
    pub fn with_cookie_jar(mut self, jar_path: &std::path::Path) -> Result<Self, HttpError> {
        let cookie = load_cookies_from_jar(jar_path)?;
        self.cookie = Some(match (self.cookie, cookie) {
            (Some(existing), jar) if !jar.is_empty() => format!("{existing}; {jar}"),
            (None, jar) => jar,
            (existing, _) => existing.unwrap_or_default(),
        });
        Ok(self)
    }
}

/// Parse a Netscape-format cookie jar (curl `-c`/`--cookie-jar`) into a
/// `name=value; ...` Cookie header value. Supports tab-separated lines:
/// domain, tailmatch, path, secure, expiry, name, value.
pub fn load_cookies_from_jar(path: &std::path::Path) -> Result<String, HttpError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| HttpError::Ssrf(format!("cookie jar unreadable: {e}")))?;
    Ok(parse_cookie_jar(&text))
}

pub fn parse_cookie_jar(text: &str) -> String {
    let mut cookies = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 7 {
            let (name, value) = (parts[5].trim(), parts[6].trim());
            if !name.is_empty() {
                cookies.push(format!("{name}={value}"));
            }
        } else if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if !k.is_empty() && !k.contains(' ') {
                cookies.push(format!("{}={}", k, v.trim()));
            }
        }
    }
    cookies.join("; ")
}

/// One form-login step. Later steps can carry different credentials and
/// field names, enabling multi-step flows (for example a second factor
/// confirmation page).
#[derive(Debug, Clone)]
pub struct FormLoginStepConfig {
    pub login_url: String,
    pub username_field: String,
    pub password_field: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl FormLoginStepConfig {
    pub fn new(login_url: impl Into<String>) -> Self {
        Self {
            login_url: login_url.into(),
            username_field: "username".into(),
            password_field: "password".into(),
            username: None,
            password: None,
        }
    }
}

/// Configuration for a form-login flow.
#[derive(Debug, Clone)]
pub struct FormLoginConfig {
    pub login_url: String,
    pub username_field: String,
    pub password_field: String,
    /// Additional steps executed after the first step, in order.
    pub steps: Vec<FormLoginStepConfig>,
}

impl FormLoginConfig {
    pub fn new(login_url: impl Into<String>) -> Self {
        Self {
            login_url: login_url.into(),
            username_field: "username".into(),
            password_field: "password".into(),
            steps: Vec::new(),
        }
    }
}

/// Result of a successful form login. The password is never stored here,
/// never logged, and never embedded in error messages.
#[derive(Debug, Clone, Default)]
pub struct FormLoginResult {
    /// Session profile to inject into subsequent requests.
    pub auth: AuthProfile,
    /// Page reached after login (redirect target), if any. Use as an
    /// authenticated spider seed.
    pub post_login_url: Option<String>,
}

/// Perform one or more form-login steps. Each step GETs its form page
/// (harvesting hidden CSRF tokens), then POSTs credentials without
/// following redirects so the `Set-Cookie` on the response (usually a
/// 302) is captured directly. Cookies from one step are sent on later
/// steps, enabling multi-step flows and session-cookie rotation. All
/// URLs pass the same SSRF validation as regular requests.
pub async fn perform_form_login(
    base: &ClientConfig,
    login: &FormLoginConfig,
    username: &str,
    password: &str,
) -> Result<FormLoginResult, HttpError> {
    let no_redirect = Client::builder()
        .timeout(base.timeout)
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(&base.user_agent)
        .build()
        .map_err(|e| HttpError::Build(e.to_string()))?;

    let mut steps = vec![FormLoginStepConfig {
        login_url: login.login_url.clone(),
        username_field: login.username_field.clone(),
        password_field: login.password_field.clone(),
        username: Some(username.to_string()),
        password: Some(password.to_string()),
    }];
    steps.extend(login.steps.clone());

    let mut all_cookies: Vec<String> = Vec::new();
    let mut post_login_url = None;
    for step in steps {
        let outcome = perform_login_step(base, &no_redirect, &step, &all_cookies).await?;
        all_cookies.extend(outcome.cookies);
        if let Some(url) = outcome.post_login_url {
            post_login_url = Some(url);
        }
    }

    let cookie_value = merge_cookie_headers(&all_cookies);
    tracing::info!(
        login_url = %login.login_url,
        post_login_url = ?post_login_url,
        "form login completed"
    );
    Ok(FormLoginResult {
        auth: AuthProfile {
            headers: base.auth.headers.clone(),
            cookie: if cookie_value.is_empty() {
                None
            } else {
                Some(cookie_value)
            },
            basic: base.auth.basic.clone(),
        },
        post_login_url,
    })
}

struct LoginStepOutcome {
    cookies: Vec<String>,
    post_login_url: Option<String>,
}

/// Perform a single form-login step, carrying `prior_cookies` into both
/// the GET and POST requests.
async fn perform_login_step(
    base: &ClientConfig,
    no_redirect: &Client,
    step: &FormLoginStepConfig,
    prior_cookies: &[String],
) -> Result<LoginStepOutcome, HttpError> {
    let step_username = step.username.as_deref().unwrap_or("");
    let step_password = step.password.as_deref().unwrap_or("");
    let prior_cookie_header = merge_cookie_headers(prior_cookies);

    let mut get_cfg = base.clone();
    if !prior_cookie_header.is_empty() {
        get_cfg.auth.cookie = Some(prior_cookie_header.clone());
    }
    let page = HttpClient::with_config(get_cfg)?
        .get(&step.login_url)
        .await?;
    let csrf = parse_csrf_token(&page.body);
    // Carry cookies through this step so later forms still have the
    // session state from previous steps.
    let mut cookies = prior_cookies.to_vec();
    cookies.extend(page.set_cookies());

    // POST credentials as form-urlencoded, without following redirects.
    let parsed = Url::parse(&step.login_url)?;
    validate_url(&parsed, base.allow_private)?;
    if let Some(host) = parsed.host_str() {
        assert_resolved_safe(host, base.allow_private).await?;
    }
    let mut form: Vec<(String, String)> = vec![
        (step.username_field.clone(), step_username.to_string()),
        (step.password_field.clone(), step_password.to_string()),
    ];
    if let Some((name, value)) = csrf {
        form.push((name, value));
    }
    let mut request = no_redirect.post(parsed.clone()).form(&form);
    for (k, v) in &base.auth.headers {
        request = request.header(k.as_str(), v.as_str());
    }
    let current_cookie_header = merge_cookie_headers(&cookies);
    if !current_cookie_header.is_empty() {
        request = request.header("Cookie", current_cookie_header);
    }
    let resp = request.send().await?;
    let status = resp.status();
    if !status.is_success() && !status.is_redirection() {
        // Deliberately no credentials in the error text.
        return Err(HttpError::Ssrf(format!(
            "login POST failed with status {status}"
        )));
    }
    cookies.extend(
        resp.headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string),
    );

    // If the server redirected, load the landing page and capture any
    // final cookies; its URL is the authenticated spider seed.
    let mut post_login_url = None;
    if status.is_redirection() {
        if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
            if let Ok(joined) = parsed.join(loc) {
                post_login_url = Some(joined.to_string());
                let merged = merge_cookie_headers(&cookies);
                let mut after_cfg = base.clone();
                if !merged.is_empty() {
                    after_cfg.auth.cookie = Some(merged);
                }
                if let Ok(after) = HttpClient::with_config(after_cfg)?
                    .get(joined.as_str())
                    .await
                {
                    cookies.extend(after.set_cookies());
                }
            }
        }
    }

    Ok(LoginStepOutcome {
        cookies,
        post_login_url,
    })
}

/// Merge `Set-Cookie` header values into one `Cookie` header value.
/// Later values win for the same cookie name.
pub fn merge_cookie_headers(values: &[String]) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for v in values {
        if let Some(pair) = v.split(';').next() {
            if let Some((n, val)) = pair.split_once('=') {
                let (n, val) = (n.trim().to_string(), val.trim().to_string());
                if !n.is_empty() {
                    pairs.retain(|(existing, _)| *existing != n);
                    pairs.push((n, val));
                }
            }
        }
    }
    pairs
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Extract the first hidden CSRF token from a login form's HTML.
/// Handles single/double quotes and either attribute order; matches any
/// hidden input whose name contains "csrf" (case-insensitive).
pub fn parse_csrf_token(html: &str) -> Option<(String, String)> {
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("<input") {
        let tag_start = search_from + rel;
        let tag_end = lower[tag_start..].find('>')?;
        let tag = &html[tag_start..tag_start + tag_end];
        let name = html_attr(tag, "name");
        let value = html_attr(tag, "value");
        if let (Some(n), Some(v)) = (name, value) {
            if n.to_ascii_lowercase().contains("csrf") {
                return Some((n, v));
            }
        }
        search_from = tag_start + tag_end + 1;
    }
    None
}

/// Read one quoted HTML attribute (double or single quotes) from a tag.
fn html_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    if let Some(start) = tag.to_ascii_lowercase().find(&needle) {
        let rest = &tag[start + needle.len()..];
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    let needle = format!("{attr}='");
    if let Some(start) = tag.to_ascii_lowercase().find(&needle) {
        let rest = &tag[start + needle.len()..];
        let end = rest.find('\'')?;
        return Some(rest[..end].to_string());
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphQLFinding {
    pub endpoint: String,
    pub introspection_enabled: bool,
    pub schema_types: Vec<String>,
}

impl ClientConfig {
    pub async fn probe_graphql_introspection(
        &self,
        endpoint: &str,
    ) -> Result<GraphQLFinding, HttpError> {
        let client = HttpClient::with_config(self.clone())?;
        let query = serde_json::json!({
            "query": "query { __schema { types { name } } }"
        });
        let mut req = client.inner.post(endpoint);
        for (k, v) in &self.auth.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(c) = &self.auth.cookie {
            req = req.header("Cookie", c.as_str());
        }
        if let Some((u, p)) = &self.auth.basic {
            req = req.basic_auth(u, Some(p));
        }
        let parsed = Url::parse(endpoint)?;
        validate_url(&parsed, self.allow_private)?;
        let resp = req.json(&query).send().await?;
        if !resp.status().is_success() {
            return Ok(GraphQLFinding {
                endpoint: endpoint.to_string(),
                introspection_enabled: false,
                schema_types: Vec::new(),
            });
        }
        let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        let mut types = Vec::new();
        if let Some(arr) = body
            .pointer("/data/__schema/types")
            .and_then(|v| v.as_array())
        {
            for t in arr {
                if let Some(name) = t.get("name").and_then(|v| v.as_str()) {
                    if !name.starts_with("__") {
                        types.push(name.to_string());
                    }
                }
            }
        }
        Ok(GraphQLFinding {
            endpoint: endpoint.to_string(),
            introspection_enabled: !types.is_empty(),
            schema_types: types,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub timeout: Duration,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
    /// When false (default), block loopback/private/link-local/metadata targets.
    pub allow_private: bool,
    pub user_agent: String,
    pub auth: AuthProfile,
    /// Extra DER root certificates added to the trust store (in addition
    /// to any certs from the `OWSAP_CA` env var, which is read at client
    /// construction). Used to trust a local MITM CA.
    pub extra_roots: Vec<Vec<u8>>,
}

/// Build a rustls root store from WebPKI roots plus the configured extra
/// roots and any certs from `OWSAP_CA`. Used by the WebSocket and gRPC
/// probes so custom local-CA trust applies to non-reqwest transports too.
pub(crate) fn rustls_root_store(cfg: &ClientConfig) -> rustls::RootCertStore {
    let mut store = rustls::RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in cfg.extra_roots.iter().chain(env_extra_roots().iter()) {
        if let Err(e) = store.add(rustls::pki_types::CertificateDer::from(der.clone())) {
            tracing::warn!(error = %e, "skipping invalid extra root certificate");
        }
    }
    store
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_BODY,
            allow_private: false,
            user_agent: "OWSAP-Scanner/1.0 (+defensive-assessment)".into(),
            auth: AuthProfile::default(),
            extra_roots: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponse {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub is_https: bool,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn set_cookies(&self) -> Vec<String> {
        self.header("set-cookie")
            .map(|v| v.split('\n').map(str::to_string).collect())
            .unwrap_or_default()
    }

    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    pub fn is_html(&self) -> bool {
        self.content_type()
            .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
            .unwrap_or_else(|| {
                let t = self.body.trim_start().to_ascii_lowercase();
                t.starts_with("<!doctype html") || t.starts_with("<html")
            })
    }
}

#[derive(Clone)]
pub struct HttpClient {
    pub(crate) inner: Client,
    config: ClientConfig,
}

/// Parse PEM or DER certificate bytes into DER roots. PEM parses via the
/// `pem` crate; anything that doesn't look like PEM is treated as a
/// single DER cert.
pub fn parse_certs(bytes: &[u8]) -> Vec<Vec<u8>> {
    if bytes.contains(&b'-') {
        let pem: Vec<_> = pem::parse_many(bytes)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.tag() == "CERTIFICATE")
            .map(|p| p.contents().to_vec())
            .collect();
        if !pem.is_empty() {
            return pem;
        }
    }
    vec![bytes.to_vec()]
}

/// Read the `OWSAP_CA` env var (path to a PEM/DER file) as extra roots.
/// Missing/invalid files warn instead of failing — the scan proceeds
/// with the default web roots.
pub(crate) fn env_extra_roots() -> Vec<Vec<u8>> {
    let Some(path) = std::env::var_os("OWSAP_CA") else {
        return Vec::new();
    };
    match std::fs::read(&path) {
        Ok(bytes) => {
            let roots = parse_certs(&bytes);
            tracing::info!(path = %std::path::Path::new(&path).display(), roots = roots.len(), "OWSAP_CA loaded");
            roots
        }
        Err(e) => {
            tracing::warn!(path = %std::path::Path::new(&path).display(), error = %e, "OWSAP_CA unreadable; ignoring");
            Vec::new()
        }
    }
}

impl HttpClient {
    pub fn new() -> Result<Self, HttpError> {
        Self::with_config(ClientConfig::default())
    }

    pub fn with_config(config: ClientConfig) -> Result<Self, HttpError> {
        let mut builder = Client::builder()
            .timeout(config.timeout)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::limited(config.max_redirects))
            .user_agent(&config.user_agent)
            .pool_max_idle_per_host(4);
        for der in config.extra_roots.iter().chain(env_extra_roots().iter()) {
            let cert = reqwest::Certificate::from_der(der)
                .map_err(|e| HttpError::Build(format!("invalid extra root cert: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }
        let inner = builder
            .build()
            .map_err(|e| HttpError::Build(e.to_string()))?;
        Ok(Self { inner, config })
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    pub async fn get(&self, url: &str) -> Result<HttpResponse, HttpError> {
        self.request(Method::GET, url).await
    }

    pub async fn request(&self, method: Method, url: &str) -> Result<HttpResponse, HttpError> {
        let parsed = Url::parse(url)?;
        validate_url(&parsed, self.config.allow_private)?;
        if let Some(host) = parsed.host_str() {
            assert_resolved_safe(host, self.config.allow_private).await?;
        }
        tracing::debug!(%method, url, "http request");

        let mut builder = self.inner.request(method, parsed.clone());
        for (k, v) in &self.config.auth.headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        if let Some(cookie) = &self.config.auth.cookie {
            builder = builder.header("Cookie", cookie.as_str());
        }
        if let Some((u, p)) = &self.config.auth.basic {
            builder = builder.basic_auth(u, Some(p));
        }
        let resp = builder.send().await?;
        let status = resp.status();
        let final_url = resp.url().clone();
        validate_url(&final_url, self.config.allow_private)?;
        if let Some(host) = final_url.host_str() {
            assert_resolved_safe(host, self.config.allow_private).await?;
        }

        let mut headers = BTreeMap::new();
        for (k, v) in resp.headers().iter() {
            headers
                .entry(k.as_str().to_string())
                .or_insert_with(|| v.to_str().unwrap_or("").to_string());
        }
        let set_cookies: Vec<_> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect();
        if !set_cookies.is_empty() {
            headers.insert("set-cookie".into(), set_cookies.join("\n"));
        }

        let raw = resp.bytes().await.unwrap_or_default();
        let truncated = if raw.len() > self.config.max_body_bytes {
            &raw[..self.config.max_body_bytes]
        } else {
            &raw
        };
        let body = String::from_utf8_lossy(truncated).into_owned();
        let is_https = final_url.scheme() == "https";

        Ok(HttpResponse {
            url: url.to_string(),
            final_url: final_url.to_string(),
            status: status.as_u16(),
            headers,
            body,
            is_https,
        })
    }

    pub async fn probe_path(&self, base: &str, path: &str) -> Result<HttpResponse, HttpError> {
        let base = Url::parse(base)?;
        validate_url(&base, self.config.allow_private)?;
        let url = base.join(path)?;
        self.get(url.as_str()).await
    }

    pub async fn probe_method(&self, url: &str, method: &str) -> Result<HttpResponse, HttpError> {
        let m = Method::from_bytes(method.as_bytes())
            .map_err(|_| HttpError::Method(method.to_string()))?;
        self.request(m, url).await
    }
}

/// Validate scheme and block SSRF-sensitive destinations unless `allow_private`.
pub fn validate_url(url: &Url, allow_private: bool) -> Result<(), HttpError> {
    match url.scheme() {
        "http" | "https" => {}
        other => return Err(HttpError::Scheme(other.to_string())),
    }

    let host = url
        .host_str()
        .ok_or_else(|| HttpError::Ssrf("missing host".into()))?;

    if host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case("metadata.google.internal")
    {
        if !allow_private {
            return Err(HttpError::Ssrf(format!("blocked host '{host}'")));
        }
        return Ok(());
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if !allow_private && is_blocked_ip(ip) {
            return Err(HttpError::Ssrf(format!("blocked address {ip}")));
        }
        return Ok(());
    }

    // Hostname: block obvious internal names
    let lower = host.to_ascii_lowercase();
    if !allow_private
        && (lower.ends_with(".local")
            || lower.ends_with(".internal")
            || lower.ends_with(".localhost"))
    {
        return Err(HttpError::Ssrf(format!("blocked host '{host}'")));
    }

    Ok(())
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 169 && v4.octets()[1] == 254 // link-local / cloud metadata
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0x40) == 0x40 // 100.64/10 CGNAT
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique local
        }
    }
}

pub fn same_origin_links(base: &str, html: &str, limit: usize) -> Vec<String> {
    let Ok(base_url) = Url::parse(base) else {
        return Vec::new();
    };
    let Ok(selector) = scraper::Selector::parse("a[href]") else {
        return Vec::new();
    };
    let doc = scraper::Html::parse_document(html);
    let mut out = Vec::new();
    for el in doc.select(&selector) {
        if out.len() >= limit {
            break;
        }
        let Some(href) = el.value().attr("href") else {
            continue;
        };
        if href.starts_with('#')
            || href.starts_with("mailto:")
            || href.starts_with("javascript:")
            || href.starts_with("data:")
        {
            continue;
        }
        if let Ok(joined) = base_url.join(href) {
            if joined.scheme() == base_url.scheme() && joined.host() == base_url.host() {
                let s = joined.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    out
}

pub fn is_success(status: u16) -> bool {
    StatusCode::from_u16(status)
        .map(|s| s.is_success())
        .unwrap_or(false)
}

pub fn is_interesting_exposure(status: u16, body: &str) -> bool {
    (200..400).contains(&status) && body.len() > 20
}

/// Resolve host to check literal IPs in DNS results when possible (best-effort).
pub async fn assert_resolved_safe(host: &str, allow_private: bool) -> Result<(), HttpError> {
    if allow_private {
        return Ok(());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(HttpError::Ssrf(format!("blocked address {ip}")));
        }
        return Ok(());
    }
    let Ok(addrs) = tokio::net::lookup_host((host, 80)).await else {
        return Ok(()); // connect layer will report DNS failures
    };
    for addr in addrs {
        let ip = addr.ip();
        if is_blocked_ip(ip) {
            return Err(HttpError::Ssrf(format!(
                "DNS resolved to blocked address {ip}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_loopback_by_default() {
        let url = Url::parse("http://127.0.0.1/").unwrap();
        assert!(validate_url(&url, false).is_err());
        assert!(validate_url(&url, true).is_ok());
    }

    #[test]
    fn blocks_metadata_host() {
        let url = Url::parse("http://169.254.169.254/latest").unwrap();
        assert!(validate_url(&url, false).is_err());
    }

    #[test]
    fn allows_public_https() {
        let url = Url::parse("https://example.com/path").unwrap();
        assert!(validate_url(&url, false).is_ok());
    }

    #[test]
    fn rejects_file_scheme() {
        let url = Url::parse("file:///etc/passwd").unwrap();
        assert!(matches!(
            validate_url(&url, true),
            Err(HttpError::Scheme(_))
        ));
    }

    #[test]
    fn extracts_same_origin_links() {
        let html = r##"<a href="/a">a</a><a href="https://evil.test/x">x</a><a href="#y">y</a>"##;
        let links = same_origin_links("https://example.com/", html, 10);
        assert_eq!(links, vec!["https://example.com/a".to_string()]);
    }

    #[test]
    fn parses_netscape_cookie_jar() {
        let jar = "# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tTRUE\t1893456000\tsession\tabc123\n";
        assert_eq!(parse_cookie_jar(jar), "session=abc123");
    }

    #[test]
    fn parses_simple_cookie_lines() {
        assert_eq!(parse_cookie_jar("a=1\nb=2"), "a=1; b=2");
    }

    #[test]
    fn finds_csrf_token_in_hidden_input() {
        let html = r##"<form method="post"><input type="hidden" name="csrf_token" value="tok123"><input name="username"></form>"##;
        assert_eq!(
            parse_csrf_token(html),
            Some(("csrf_token".to_string(), "tok123".to_string()))
        );
    }

    #[test]
    fn finds_csrf_token_single_quotes_reversed_attrs() {
        let html = r##"<input value='abc' name='csrfmiddlewaretoken' type='hidden'>"##;
        assert_eq!(
            parse_csrf_token(html),
            Some(("csrfmiddlewaretoken".to_string(), "abc".to_string()))
        );
    }

    #[test]
    fn no_csrf_token_returns_none() {
        let html = r##"<input type="text" name="q" value="x"><input type="hidden" name="session" value="s">"##;
        assert_eq!(parse_csrf_token(html), None);
    }

    #[test]
    fn merges_cookies_latest_wins() {
        let values = vec![
            "session=old; Path=/".to_string(),
            "theme=dark; Path=/".to_string(),
            "session=new; Path=/; HttpOnly".to_string(),
        ];
        assert_eq!(merge_cookie_headers(&values), "theme=dark; session=new");
    }
}
