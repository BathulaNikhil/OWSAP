use owsap_catalog::{
    checks_for_level, load_checks, CatalogError, CheckCatalog, CheckDef, CheckLevel, CheckMode,
};
use owsap_core::{Finding, Severity};
use owsap_http::{
    is_interesting_exposure, AuthProfile, ClientConfig, HttpClient, HttpError, HttpResponse,
};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CheckError {
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    #[error(transparent)]
    Http(#[from] HttpError),
    #[error("{0}")]
    Msg(String),
}

fn sev_from_params(params: &serde_json::Value, default: Severity) -> Severity {
    params
        .get("severity")
        .and_then(|v| v.as_str())
        .and_then(|s| match s {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" => Some(Severity::Info),
            _ => None,
        })
        .unwrap_or(default)
}

fn base_finding(def: &CheckDef, severity: Severity, summary: impl Into<String>) -> Finding {
    let top: Vec<&str> = def.top10.iter().map(|s| s.as_str()).collect();
    let atk: Vec<&str> = def.attack.iter().map(|s| s.as_str()).collect();
    let mut f = Finding::new(&def.id, &def.name, severity, summary)
        .with_top10(&top)
        .with_attack(&atk)
        .with_fix(def.summary.clone())
        .with_confidence(def.confidence.clone());
    if let Some(cwe) = &def.cwe {
        f = f.with_cwe(cwe.clone());
    }
    if let Some(cvss) = &def.cvss {
        f = f.with_cvss(cvss.clone());
    }
    f
}

fn eval_passive(def: &CheckDef, resp: &HttpResponse) -> Option<Finding> {
    let params = &def.params;
    let severity = sev_from_params(params, Severity::Medium);
    match def.kind.as_str() {
        "header_present" => {
            let header = params.get("header")?.as_str()?;
            if resp.header(header).is_none() {
                Some(
                    base_finding(def, severity, format!("Missing security header: {header}"))
                        .with_target(&resp.final_url),
                )
            } else {
                None
            }
        }
        "header_absent" => {
            let header = params.get("header")?.as_str()?;
            resp.header(header).map(|val| {
                base_finding(
                    def,
                    severity,
                    format!("Disclosure header present: {header}"),
                )
                .with_evidence(val.to_string())
                .with_target(&resp.final_url)
            })
        }
        "header_present_info" => {
            let header = params.get("header")?.as_str()?;
            resp.header(header).map(|val| {
                base_finding(def, severity, format!("Header present: {header}"))
                    .with_evidence(val.to_string())
                    .with_target(&resp.final_url)
            })
        }
        "header_equals" => {
            let header = params.get("header")?.as_str()?;
            let expect = params.get("value")?.as_str()?;
            match resp.header(header) {
                Some(v) if v.eq_ignore_ascii_case(expect) => None,
                Some(v) => Some(
                    base_finding(def, severity, format!("Header {header} should be {expect}"))
                        .with_evidence(v.to_string())
                        .with_target(&resp.final_url),
                ),
                None => Some(
                    base_finding(def, severity, format!("Missing header {header}"))
                        .with_target(&resp.final_url),
                ),
            }
        }
        "header_any_present" => {
            let headers = params.get("headers")?.as_array()?;
            let names: Vec<&str> = headers.iter().filter_map(|v| v.as_str()).collect();
            if names.iter().any(|h| resp.header(h).is_some()) {
                None
            } else {
                Some(
                    base_finding(
                        def,
                        severity,
                        format!("Missing any of: {}", names.join(", ")),
                    )
                    .with_target(&resp.final_url),
                )
            }
        }
        "header_or_csp" => {
            let header = params.get("header")?.as_str()?;
            let directive = params.get("csp_directive")?.as_str()?;
            let has_header = resp.header(header).is_some();
            let csp = resp.header("content-security-policy").unwrap_or("");
            let has_csp = csp
                .to_ascii_lowercase()
                .contains(&directive.to_ascii_lowercase());
            if has_header || has_csp {
                None
            } else {
                Some(
                    base_finding(
                        def,
                        severity,
                        format!("Missing {header} and CSP {directive}"),
                    )
                    .with_target(&resp.final_url),
                )
            }
        }
        "hsts_if_https" => {
            if !resp.is_https {
                return None;
            }
            if resp.header("strict-transport-security").is_some() {
                None
            } else {
                Some(
                    base_finding(def, severity, "HTTPS response missing HSTS")
                        .with_target(&resp.final_url),
                )
            }
        }
        "https_scheme" => {
            if resp.is_https {
                None
            } else {
                Some(
                    base_finding(def, severity, "Target URL uses HTTP, not HTTPS")
                        .with_target(&resp.url),
                )
            }
        }
        "header_present_if_html" => {
            if !resp.is_html() {
                return None;
            }
            let header = params.get("header")?.as_str()?;
            if resp.header(header).is_none() {
                Some(
                    base_finding(def, severity, format!("HTML response missing {header}"))
                        .with_target(&resp.final_url),
                )
            } else {
                None
            }
        }
        "cors_star" => {
            let acao = resp.header("access-control-allow-origin")?;
            if acao.trim() == "*" {
                Some(
                    base_finding(def, severity, "CORS allows any origin (*)")
                        .with_evidence(acao.to_string())
                        .with_target(&resp.final_url),
                )
            } else {
                None
            }
        }
        "header_regex" => {
            let header = params.get("header")?.as_str()?;
            let pattern = params
                .get("pattern")
                .and_then(|v| v.as_str())
                .unwrap_or(".*");
            let invert = params
                .get("invert")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let re = Regex::new(pattern).ok()?;
            match resp.header(header) {
                Some(v) => {
                    let matched = re.is_match(v);
                    if (invert && matched) || (!invert && !matched) {
                        Some(
                            base_finding(
                                def,
                                severity,
                                format!("Header {header} does not match expected policy"),
                            )
                            .with_evidence(v.to_string())
                            .with_target(&resp.final_url),
                        )
                    } else {
                        None
                    }
                }
                None => {
                    if invert {
                        None
                    } else {
                        Some(
                            base_finding(
                                def,
                                severity,
                                format!("Header {header} missing for regex policy"),
                            )
                            .with_target(&resp.final_url),
                        )
                    }
                }
            }
        }
        "cookie_flag" => {
            let flag = params.get("flag")?.as_str()?.to_ascii_lowercase();
            let https_only = params
                .get("https_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if https_only && !resp.is_https {
                return None;
            }
            let cookies = resp.set_cookies();
            if cookies.is_empty() {
                return None;
            }
            for c in &cookies {
                let lower = c.to_ascii_lowercase();
                if !lower.contains(&flag) {
                    return Some(
                        base_finding(def, severity, format!("Set-Cookie missing {flag} flag"))
                            .with_evidence(c.clone())
                            .with_target(&resp.final_url),
                    );
                }
            }
            None
        }
        "cookie_regex" => {
            let pattern = params.get("pattern")?.as_str()?;
            let invert = params
                .get("invert")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let re = Regex::new(pattern).ok()?;
            let cookies = resp.set_cookies();
            if cookies.is_empty() {
                return None;
            }
            if invert {
                for c in &cookies {
                    if re.is_match(c) {
                        return Some(
                            base_finding(
                                def,
                                severity,
                                "Set-Cookie matches prohibited cookie policy",
                            )
                            .with_evidence(c.clone())
                            .with_target(&resp.final_url),
                        );
                    }
                }
                None
            } else if cookies.iter().any(|c| re.is_match(c)) {
                None
            } else {
                let evidence = cookies.join("; ");
                Some(
                    base_finding(
                        def,
                        severity,
                        "No Set-Cookie matches required cookie policy",
                    )
                    .with_evidence(evidence)
                    .with_target(&resp.final_url),
                )
            }
        }
        "cookie_samesite" => {
            let cookies = resp.set_cookies();
            if cookies.is_empty() {
                return None;
            }
            for c in &cookies {
                let lower = c.to_ascii_lowercase();
                if !lower.contains("samesite=") {
                    return Some(
                        base_finding(def, severity, "Set-Cookie missing SameSite")
                            .with_evidence(c.clone())
                            .with_target(&resp.final_url),
                    );
                }
            }
            None
        }
        "cookie_prefix" => {
            let cookies = resp.set_cookies();
            if cookies.is_empty() {
                return None;
            }
            for c in &cookies {
                let lower = c.to_ascii_lowercase();
                let name_part = lower.split(';').next().unwrap_or(&lower).trim();
                let name = name_part.split('=').next().unwrap_or(name_part).trim();
                // Attribute checks below must only look at the part after
                // the first ';' so the __Host-/__Secure- names themselves
                // (which contain "secure") cannot satisfy the rule.
                let attrs = lower.split_once(';').map(|(_, rest)| rest).unwrap_or("");
                if name.starts_with("__host-") {
                    let compliant = attrs.contains("secure")
                        && attrs.contains("path=/")
                        && !attrs.contains("domain=");
                    if !compliant {
                        return Some(
                            base_finding(
                                def,
                                severity,
                                "Cookie __Host- prefix must be Secure with Path=/ and no Domain",
                            )
                            .with_evidence(c.clone())
                            .with_target(&resp.final_url),
                        );
                    }
                } else if name.starts_with("__secure-") && !attrs.contains("secure") {
                    return Some(
                        base_finding(def, severity, "Cookie __Secure- prefix must set Secure")
                            .with_evidence(c.clone())
                            .with_target(&resp.final_url),
                    );
                }
            }
            None
        }
        "js_surface" => {
            let pattern = params.get("pattern")?.as_str()?;
            let re = Regex::new(pattern).ok()?;
            if re.is_match(&resp.body) {
                let snip: String = resp.body.chars().take(300).collect();
                let redacted = owsap_secrets::redact_text(&snip);
                Some(
                    base_finding(
                        def,
                        severity,
                        "Risky JavaScript sink or DOM API is present in the response",
                    )
                    .with_evidence(redacted)
                    .with_target(&resp.final_url),
                )
            } else {
                None
            }
        }
        "storage_inspect" => {
            let pattern = params
                .get("pattern")
                .and_then(|v| v.as_str())
                .unwrap_or("localStorage|sessionStorage|indexedDB");
            let re = Regex::new(pattern).ok()?;
            if re.is_match(&resp.body) {
                let snip: String = resp.body.chars().take(300).collect();
                let redacted = owsap_secrets::redact_text(&snip);
                Some(
                    base_finding(
                        def,
                        severity,
                        "Browser storage API is present; verify sensitive values are not persisted",
                    )
                    .with_evidence(redacted)
                    .with_target(&resp.final_url),
                )
            } else {
                None
            }
        }
        "body_secrets" => {
            let hits = owsap_secrets::scan_hits(&resp.body);
            if hits.is_empty() {
                return None;
            }
            // Aggregate redacted hits into one finding per response.
            let mut patterns: Vec<String> =
                hits.iter().map(|h| h.pattern.id().to_string()).collect();
            patterns.sort();
            patterns.dedup();
            let details: Vec<String> = hits.iter().take(5).map(|h| h.evidence()).collect();
            Some(
                base_finding(
                    def,
                    hits[0].pattern.severity(),
                    format!(
                        "Secret-like material in body ({}: {} hit(s))",
                        patterns.join(", "),
                        hits.len()
                    ),
                )
                .with_evidence(details.join("; "))
                .with_target(&resp.final_url),
            )
        }
        "body_regex_absent" => {
            let pattern = params.get("pattern")?.as_str()?;
            let re = Regex::new(pattern).ok()?;
            if re.is_match(&resp.body) {
                // Snippets are redacted so secret bytes never reach reports.
                let snip: String = resp.body.chars().take(180).collect();
                let redacted = owsap_secrets::redact_text(&snip);
                Some(
                    base_finding(def, severity, "Sensitive pattern found in body")
                        .with_evidence(redacted)
                        .with_target(&resp.final_url),
                )
            } else {
                None
            }
        }
        _ => None,
    }
}

async fn eval_active(
    client: &HttpClient,
    def: &CheckDef,
    base_url: &str,
) -> Result<Option<Finding>, CheckError> {
    let params = &def.params;
    let severity = sev_from_params(params, Severity::Medium);
    match def.kind.as_str() {
        "path_should_deny" => {
            let path = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CheckError::Msg("path required".into()))?;
            let resp = client.probe_path(base_url, path).await?;
            if is_interesting_exposure(resp.status, &resp.body) {
                Ok(Some(
                    base_finding(
                        def,
                        severity,
                        format!("Sensitive path appears readable: {path} ({})", resp.status),
                    )
                    .with_evidence(format!("status={} len={}", resp.status, resp.body.len()))
                    .with_target(&resp.final_url),
                ))
            } else {
                Ok(None)
            }
        }
        "path_info_if_200" => {
            let path = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CheckError::Msg("path required".into()))?;
            let resp = client.probe_path(base_url, path).await?;
            if (200..300).contains(&resp.status) {
                Ok(Some(
                    base_finding(def, severity, format!("{path} returned {}", resp.status))
                        .with_target(&resp.final_url),
                ))
            } else {
                Ok(None)
            }
        }
        "path_missing_info" => {
            let path = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CheckError::Msg("path required".into()))?;
            let resp = client.probe_path(base_url, path).await?;
            if !(200..300).contains(&resp.status) {
                Ok(Some(
                    base_finding(
                        def,
                        severity,
                        format!("{path} not found (consider publishing security contact)"),
                    )
                    .with_target(&resp.final_url),
                ))
            } else {
                Ok(None)
            }
        }
        "path_admin_hint" => {
            let path = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CheckError::Msg("path required".into()))?;
            let resp = client.probe_path(base_url, path).await?;
            if (200..300).contains(&resp.status) {
                let body_l = resp.body.to_ascii_lowercase();
                let looks_login = body_l.contains("password") || body_l.contains("login");
                if !looks_login {
                    Ok(Some(
                        base_finding(
                            def,
                            severity,
                            format!("{path} returned 2xx without obvious login markers"),
                        )
                        .with_target(&resp.final_url),
                    ))
                } else {
                    Ok(None)
                }
            } else {
                Ok(None)
            }
        }
        "method_denied" => {
            let method = params
                .get("method")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CheckError::Msg("method required".into()))?;
            let resp = client.probe_method(base_url, method).await?;
            if (200..300).contains(&resp.status) {
                Ok(Some(
                    base_finding(
                        def,
                        severity,
                        format!("HTTP {method} appears enabled ({})", resp.status),
                    )
                    .with_target(&resp.final_url),
                ))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

/// Future returned by a session refresher.
pub type SessionRefresherFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Option<AuthProfile>, HttpError>> + Send>,
>;

/// Function used to obtain a fresh session profile when the current one
/// appears expired. The refresher is called at most once per run.
pub type SessionRefresherFn = std::sync::Arc<dyn Fn() -> SessionRefresherFuture + Send + Sync>;

#[derive(Clone)]
pub struct SessionRefresher(SessionRefresherFn);

impl SessionRefresher {
    pub fn new<F>(f: F) -> Self
    where
        F: Fn() -> SessionRefresherFuture + Send + Sync + 'static,
    {
        Self(std::sync::Arc::new(f))
    }

    pub async fn refresh(&self) -> Result<Option<AuthProfile>, HttpError> {
        (self.0)().await
    }
}

impl std::fmt::Debug for SessionRefresher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRefresher").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct RunOptions {
    pub level: CheckLevel,
    pub passive_only: bool,
    pub include_active: bool,
    /// Permit loopback/private targets (local lab / authorized internal scans).
    pub allow_private: bool,
    /// Delay between active probes to avoid hammering targets.
    pub request_delay_ms: u64,
    pub auth: AuthProfile,
    /// Optional callback to obtain a fresh session when the first response
    /// looks like a login gate / expired session.
    pub session_refresher: Option<SessionRefresher>,
    /// Check IDs suppressed by a baseline (`--baseline` / `owsap baseline`).
    pub baseline_ids: HashSet<String>,
    pub soft404_hashes: HashSet<String>,
    /// Max concurrent active checks (buffered, `future::stream`).
    pub concurrency: usize,
    /// Extra `cdylib` plugins merged into the catalog before running.
    pub plugin_paths: Vec<std::path::PathBuf>,
}

impl std::fmt::Debug for RunOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunOptions")
            .field("level", &self.level)
            .field("passive_only", &self.passive_only)
            .field("include_active", &self.include_active)
            .field("allow_private", &self.allow_private)
            .field("request_delay_ms", &self.request_delay_ms)
            .field("auth", &self.auth)
            .field("session_refresher", &self.session_refresher)
            .field("baseline_ids", &self.baseline_ids)
            .field("soft404_hashes", &self.soft404_hashes)
            .field("concurrency", &self.concurrency)
            .field("plugin_paths", &self.plugin_paths)
            .finish()
    }
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            level: CheckLevel::L1,
            passive_only: false,
            include_active: true,
            allow_private: false,
            request_delay_ms: 50,
            auth: AuthProfile::default(),
            session_refresher: None,
            baseline_ids: HashSet::new(),
            soft404_hashes: HashSet::new(),
            concurrency: 4,
            plugin_paths: Vec::new(),
        }
    }
}

pub fn body_hash(body: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn load_baseline(path: &Path) -> HashSet<String> {
    fs::read_to_string(path)
        .ok()
        .map(|t| {
            t.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub fn save_baseline(path: &Path, ids: &[String]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut lines = ids.to_vec();
    lines.sort();
    lines.dedup();
    fs::write(path, lines.join("\n") + "\n")
}

/// Validate that every check maps to its Top 10, attack component, WSTG
/// tag, and a supported kind. Fails CI (`owsap check validate`) otherwise.
/// The catalog must also cover every WSTG category at least once.
pub fn validate_catalog_kinds(catalog: &CheckCatalog) -> Result<(), CheckError> {
    const WSTG_CATEGORIES: &[&str] = &[
        "INFO", "CONF", "IDNT", "ATHN", "ATHZ", "SESS", "INPV", "ERRH", "CRYP", "BUSL", "CLNT",
        "API",
    ];

    const KNOWN: &[&str] = &[
        "header_present",
        "header_absent",
        "header_present_info",
        "header_equals",
        "header_any_present",
        "header_or_csp",
        "hsts_if_https",
        "https_scheme",
        "header_present_if_html",
        "cors_star",
        "cookie_flag",
        "cookie_regex",
        "cookie_samesite",
        "cookie_prefix",
        "header_regex",
        "js_surface",
        "storage_inspect",
        "body_secrets",
        "body_regex_absent",
        "path_should_deny",
        "path_info_if_200",
        "path_missing_info",
        "path_admin_hint",
        "method_denied",
    ];
    let mut ids = HashSet::new();
    let mut seen_categories: HashSet<&str> = HashSet::new();
    for c in &catalog.checks {
        if !ids.insert(c.id.clone()) {
            return Err(CheckError::Msg(format!("duplicate check id {}", c.id)));
        }
        for wstg in &c.wstg {
            if let Some(rest) = wstg.strip_prefix("WSTG-") {
                if let Some(category) = rest.split('-').next() {
                    // Categories are 4-letter codes, e.g. CONF only.
                    seen_categories.insert(category);
                }
            }
        }
        if c.top10.is_empty() || c.attack.is_empty() {
            return Err(CheckError::Msg(format!(
                "check {} missing top10/attack",
                c.id
            )));
        }
        if c.wstg.is_empty() {
            return Err(CheckError::Msg(format!(
                "check {} missing wstg mapping",
                c.id
            )));
        }
        if !matches!(
            c.confidence.to_ascii_lowercase().as_str(),
            "high" | "medium" | "low"
        ) {
            return Err(CheckError::Msg(format!(
                "check {} invalid confidence '{}' (expected high|medium|low)",
                c.id, c.confidence
            )));
        }
        // CWE mapping is required for every check (best-effort mapping for
        // legacy ids is backfilled in data/checks.json).
        match &c.cwe {
            None => {
                return Err(CheckError::Msg(format!(
                    "check {} missing cwe mapping",
                    c.id
                )))
            }
            Some(w) => {
                let ok = w.starts_with("CWE-")
                    && w.len() > 4
                    && w[4..].chars().all(|ch| ch.is_ascii_digit());
                if !ok {
                    return Err(CheckError::Msg(format!(
                        "check {} malformed cwe '{}' (expected CWE-<n>)",
                        c.id, w
                    )));
                }
            }
        }
        if c.id.trim().is_empty() {
            return Err(CheckError::Msg("check with empty id".into()));
        }
        if !KNOWN.contains(&c.kind.as_str()) {
            return Err(CheckError::Msg(format!(
                "unknown kind '{}' on {}",
                c.kind, c.id
            )));
        }
    }
    for category in WSTG_CATEGORIES {
        if !seen_categories.contains(category) {
            return Err(CheckError::Msg(format!(
                "catalog is missing WSTG category {category}"
            )));
        }
    }
    Ok(())
}

fn response_looks_session_gated(resp: &HttpResponse) -> bool {
    if resp.status == 401 || resp.status == 403 {
        return true;
    }
    let final_url = resp.final_url.to_ascii_lowercase();
    let body = resp.body.to_ascii_lowercase();
    final_url.contains("/login")
        && (body.contains("password") || body.contains("csrf") || body.contains("sign in"))
}

async fn refresh_session_once(
    opts: &RunOptions,
    client: &HttpClient,
    target: &str,
    primary: HttpResponse,
) -> Result<(HttpClient, HttpResponse), CheckError> {
    if !response_looks_session_gated(&primary) {
        return Ok((client.clone(), primary));
    }
    let Some(refresher) = &opts.session_refresher else {
        return Ok((client.clone(), primary));
    };
    let refreshed = match refresher.refresh().await {
        Ok(Some(auth)) => auth,
        Ok(None) => return Ok((client.clone(), primary)),
        Err(e) => {
            tracing::warn!(error = %e, "session refresh failed; continuing with gated response");
            return Ok((client.clone(), primary));
        }
    };
    let refreshed_client = HttpClient::with_config(ClientConfig {
        allow_private: opts.allow_private,
        auth: refreshed,
        ..ClientConfig::default()
    })?;
    match refreshed_client.get(target).await {
        Ok(retry) => {
            tracing::info!("session refreshed; retrying target with new cookie");
            Ok((refreshed_client, retry))
        }
        Err(_) => Ok((client.clone(), primary)),
    }
}

pub async fn run_checks_on_url(
    target: &str,
    opts: &RunOptions,
) -> Result<Vec<Finding>, CheckError> {
    let mut catalog = load_checks()?;
    if !opts.plugin_paths.is_empty() {
        owsap_plugin::merge_plugins(&mut catalog, &opts.plugin_paths);
    }
    validate_catalog_kinds(&catalog)?;
    let client = HttpClient::with_config(ClientConfig {
        allow_private: opts.allow_private,
        auth: opts.auth.clone(),
        ..ClientConfig::default()
    })?;
    tracing::info!(target, allow_private = opts.allow_private, "running checks");
    let primary = client.get(target).await?;
    let (client, primary) = refresh_session_once(opts, &client, target, primary).await?;
    // Soft-404 fingerprint: known 404 body hashes suppress exposure findings
    let mut soft404 = opts.soft404_hashes.clone();
    if soft404.is_empty() {
        if let Ok(r404) = client
            .probe_path(target, "/owsap-soft404-probe-9f3a2")
            .await
        {
            soft404.insert(body_hash(&r404.body));
        }
    }
    let mut findings = Vec::new();

    // Own the selected defs so active futures never borrow the catalog
    // (keeps the returned future 'static and Send through call layers).
    let selected: Vec<CheckDef> = checks_for_level(&catalog, opts.level.clone())
        .into_iter()
        .filter(|d| !opts.baseline_ids.contains(&d.id))
        .cloned()
        .collect();
    drop(catalog);
    for def in selected.iter().filter(|d| d.mode == CheckMode::Passive) {
        if let Some(f) = eval_passive(def, &primary) {
            findings.push(f);
        }
    }
    let active: Vec<CheckDef> = selected
        .into_iter()
        .filter(|d| d.mode == CheckMode::Active)
        .collect();
    if !active.is_empty() && !opts.passive_only && opts.include_active {
        use futures::stream::{self, StreamExt};
        let concurrency = std::cmp::max(opts.concurrency.max(1), 1);
        let delay = opts.request_delay_ms;
        let mut stream = stream::iter(active.into_iter().map(|def| {
            let client = client.clone();
            let soft404 = soft404.clone();
            let target_owned = target.to_string();
            async move {
                if delay > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                match eval_active_filtered(&client, &def, &target_owned, &soft404).await {
                    Ok(Some(f)) => Some(f),
                    Ok(None) => None,
                    Err(e) => {
                        tracing::warn!(check = %def.id, error = %e, "active check failed");
                        None
                    }
                }
            }
        }))
        .buffer_unordered(concurrency);
        while let Some(f) = stream.next().await {
            if let Some(finding) = f {
                findings.push(finding);
            }
        }
    }
    Ok(findings)
}

async fn eval_active_filtered(
    client: &HttpClient,
    def: &CheckDef,
    base_url: &str,
    soft404: &HashSet<String>,
) -> Result<Option<Finding>, CheckError> {
    let finding = eval_active(client, def, base_url).await?;
    if let Some(f) = &finding {
        if def.kind == "path_should_deny" {
            if let Some(path) = def.params.get("path").and_then(|v| v.as_str()) {
                if let Ok(resp) = client.probe_path(base_url, path).await {
                    if soft404.contains(&body_hash(&resp.body)) {
                        return Ok(None);
                    }
                }
            }
            let _ = f;
        }
    }
    Ok(finding)
}

pub fn list_checks(level: Option<CheckLevel>) -> Result<CheckCatalog, CheckError> {
    let empty: &[std::path::PathBuf] = &[];
    list_checks_with_plugins(level, empty)
}

pub fn list_checks_with_plugins(
    level: Option<CheckLevel>,
    plugin_paths: &[impl AsRef<std::path::Path>],
) -> Result<CheckCatalog, CheckError> {
    let mut cat = load_checks()?;
    if !plugin_paths.is_empty() {
        owsap_plugin::merge_plugins(&mut cat, plugin_paths);
    }
    if let Some(level) = level {
        cat.checks = checks_for_level(&cat, level).into_iter().cloned().collect();
    }
    Ok(cat)
}

pub fn parse_level(s: &str) -> Result<CheckLevel, CheckError> {
    match s.to_ascii_uppercase().as_str() {
        "L1" => Ok(CheckLevel::L1),
        "L2" => Ok(CheckLevel::L2),
        _ => Err(CheckError::Msg(format!("unknown level: {s}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_resp(headers: Vec<(&str, &str)>, body: &str, https: bool) -> HttpResponse {
        let mut map = std::collections::BTreeMap::new();
        for (k, v) in headers {
            map.insert(k.to_string(), v.to_string());
        }
        HttpResponse {
            url: "https://example.com/".into(),
            final_url: "https://example.com/".into(),
            status: 200,
            headers: map,
            body: body.into(),
            is_https: https,
        }
    }

    #[test]
    fn detects_missing_csp() {
        let cat = load_checks().unwrap();
        let def = find_check_def(&cat, "CHK-HDR-CSP");
        let resp = sample_resp(vec![], "<html></html>", true);
        assert!(eval_passive(def, &resp).is_some());
    }

    #[test]
    fn passes_when_csp_present() {
        let cat = load_checks().unwrap();
        let def = find_check_def(&cat, "CHK-HDR-CSP");
        let resp = sample_resp(
            vec![("content-security-policy", "default-src 'self'")],
            "<html></html>",
            true,
        );
        assert!(eval_passive(def, &resp).is_none());
    }

    #[test]
    fn detects_sql_error_leak() {
        let cat = load_checks().unwrap();
        let def = find_check_def(&cat, "CHK-BODY-SQL");
        let resp = sample_resp(vec![], "You have an error in your SQL syntax", true);
        let f = eval_passive(def, &resp).unwrap();
        assert_eq!(f.severity, Severity::High);
    }

    #[test]
    fn header_regex_flags_forbidden_and_required_patterns() {
        let cat = load_checks().unwrap();
        let def = find_check_def(&cat, "CHK-API-CORS-REGEX");
        let resp = sample_resp(
            vec![("access-control-allow-origin", "*")],
            "<html></html>",
            true,
        );
        assert!(eval_passive(def, &resp).is_some());
        let ok_resp = sample_resp(
            vec![("access-control-allow-origin", "https://example.com")],
            "<html></html>",
            true,
        );
        assert!(eval_passive(def, &ok_resp).is_none());
    }

    #[test]
    fn cookie_regex_checks_required_and_forbidden_policies() {
        let cat = load_checks().unwrap();
        let required = find_check_def(&cat, "CHK-SESS-COOKIE-SAMESITE-REGEX");
        let bad = sample_resp(
            vec![("set-cookie", "session=abc; Path=/")],
            "<html></html>",
            true,
        );
        assert!(eval_passive(required, &bad).is_some());
        let good = sample_resp(
            vec![("set-cookie", "session=abc; Path=/; SameSite=Lax")],
            "<html></html>",
            true,
        );
        assert!(eval_passive(required, &good).is_none());

        let forbidden = find_check_def(&cat, "CHK-SESS-COOKIE-SAMESITE-NONE");
        let none_cookie = sample_resp(
            vec![("set-cookie", "session=abc; Path=/; SameSite=None; Secure")],
            "<html></html>",
            true,
        );
        assert!(eval_passive(forbidden, &none_cookie).is_some());
    }

    #[test]
    fn js_surface_and_storage_kinds_detect_sinks() {
        let cat = load_checks().unwrap();
        let eval_def = find_check_def(&cat, "CHK-JS-EVAL");
        let resp = sample_resp(vec![], "<script>eval('x')</script>", true);
        assert!(eval_passive(eval_def, &resp).is_some());
        let storage_def = find_check_def(&cat, "CHK-STORAGE-LOCAL");
        let storage_resp = sample_resp(
            vec![],
            "<script>localStorage.setItem('k','v')</script>",
            true,
        );
        assert!(eval_passive(storage_def, &storage_resp).is_some());
    }

    fn find_check_def<'a>(cat: &'a owsap_catalog::CheckCatalog, id: &str) -> &'a CheckDef {
        cat.checks.iter().find(|c| c.id == id).expect("check")
    }
}
