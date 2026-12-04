use owsap_catalog::CheckLevel;
use owsap_checks::{parse_level, run_checks_on_url, CheckError, RunOptions, SessionRefresher};
use owsap_core::{Finding, RunReport, Severity};
use owsap_http::{same_origin_links, AuthProfile, ClientConfig, HttpClient};
use owsap_openapi::{load_openapi, safe_requests};
use std::collections::HashSet;
use std::path::Path;
use thiserror::Error;
pub mod browser;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error(transparent)]
    Check(#[from] CheckError),
    #[error(transparent)]
    Http(#[from] owsap_http::HttpError),
    #[error(transparent)]
    OpenApi(#[from] owsap_openapi::OpenApiError),
}

/// GraphQL probing depth. `--graphql-mode` supersedes the legacy
/// `--allow-graphql` flag (which maps to `Basic` for compatibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GraphqlMode {
    #[default]
    Off,
    Basic,
    Full,
}

impl GraphqlMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Ok(Self::Off),
            "basic" => Ok(Self::Basic),
            "full" => Ok(Self::Full),
            other => Err(format!(
                "invalid graphql mode '{other}' (expected off|basic|full)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub passive_only: bool,
    pub level: CheckLevel,
    pub spider: bool,
    pub spider_depth: usize,
    pub spider_limit: usize,
    pub allow_private: bool,
    pub request_delay_ms: u64,
    pub auth: AuthProfile,
    pub session_refresher: Option<SessionRefresher>,
    /// Extra authenticated seed URLs (e.g. the post-login landing page from
    /// a form login). Spidered in addition to the scan target.
    pub extra_seeds: Vec<String>,
    pub baseline_ids: HashSet<String>,
    pub respect_robots: bool,
    pub concurrency: usize,
    pub allow_graphql: bool,
    pub graphql_endpoint: Option<String>,
    /// GraphQL probing depth (probes run when not Off, or when
    /// `allow_graphql` is set for backwards compatibility).
    pub graphql_mode: GraphqlMode,
    /// WebSocket endpoints to probe (explicit `ws://`/`wss://` URLs).
    pub ws_urls: Vec<String>,
    /// Run gRPC server-reflection discovery against `grpc_endpoint`
    /// (or the scan target).
    pub grpc_reflection: bool,
    pub grpc_endpoint: Option<String>,
    pub plugin_paths: Vec<std::path::PathBuf>,
    /// Run the optional headless-browser probe (rendered DOM, screenshots,
    /// JS surface) before the HTTP spider. Requires the `browser` feature;
    /// without it this is a no-op.
    pub browser: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            passive_only: false,
            level: CheckLevel::L1,
            spider: true,
            spider_depth: 2,
            spider_limit: 50,
            allow_private: false,
            request_delay_ms: 50,
            auth: AuthProfile::default(),
            session_refresher: None,
            extra_seeds: Vec::new(),
            baseline_ids: HashSet::new(),
            respect_robots: true,
            concurrency: 4,
            allow_graphql: false,
            graphql_endpoint: None,
            graphql_mode: GraphqlMode::Off,
            ws_urls: Vec::new(),
            grpc_reflection: false,
            grpc_endpoint: None,
            plugin_paths: Vec::new(),
            browser: false,
        }
    }
}

fn run_opts(opts: &ScanOptions, passive_only: bool) -> RunOptions {
    RunOptions {
        level: opts.level.clone(),
        passive_only,
        include_active: !passive_only,
        allow_private: opts.allow_private,
        request_delay_ms: opts.request_delay_ms,
        auth: opts.auth.clone(),
        session_refresher: opts.session_refresher.clone(),
        baseline_ids: opts.baseline_ids.clone(),
        soft404_hashes: HashSet::new(),
        concurrency: opts.concurrency,
        plugin_paths: opts.plugin_paths.clone(),
    }
}

/// Parse `Disallow:` rules from robots.txt. Returns path prefixes to skip
/// when `respect_robots` is enabled.
pub fn parse_robots_disallow(robots_txt: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in robots_txt.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Disallow:") {
            let path = rest.trim();
            if !path.is_empty() && path != "/" {
                out.push(path.to_string());
            }
        }
    }
    out
}

fn is_robots_disallowed(url: &str, disallows: &[String]) -> bool {
    if disallows.is_empty() {
        return false;
    }
    if let Ok(parsed) = url::Url::parse(url) {
        let path = parsed.path();
        return disallows.iter().any(|d| path.starts_with(d.as_str()));
    }
    false
}

/// Scan a single URL (passive/active checks) plus, when `spider` is set, a
/// breadth-first crawl of same-origin links up to `spider_depth`, honoring
/// `robots.txt` `Disallow` rules and the concurrency bound.
pub async fn scan_url(target: &str, opts: &ScanOptions) -> Result<RunReport, ScanError> {
    let mut report = RunReport::start("scan", target);
    tracing::info!(target, spider = opts.spider, "scan started");
    let mut findings = run_checks_on_url(target, &run_opts(opts, opts.passive_only)).await?;

    // GraphQL probing (opt-in only). Mode resolution: an explicit
    // GraphqlMode wins; `allow_graphql` remains as a legacy Basic alias.
    let graphql_mode = if opts.graphql_mode != GraphqlMode::Off {
        opts.graphql_mode
    } else if opts.allow_graphql {
        GraphqlMode::Basic
    } else {
        GraphqlMode::Off
    };
    if graphql_mode != GraphqlMode::Off {
        let endpoint = opts
            .graphql_endpoint
            .clone()
            .unwrap_or_else(|| format!("{}/graphql", target.trim_end_matches('/')));
        let cfg = ClientConfig {
            allow_private: opts.allow_private,
            auth: opts.auth.clone(),
            ..ClientConfig::default()
        };
        match cfg.probe_graphql_introspection(&endpoint).await {
            Ok(g) if g.introspection_enabled => {
                findings.push(
                    Finding::new(
                        "CHK-GRAPHQL-INTROSPECTION",
                        "GraphQL introspection enabled",
                        Severity::Info,
                        format!(
                            "Introspection exposes {} types at {}",
                            g.schema_types.len(),
                            g.endpoint
                        ),
                    )
                    .with_target(&g.endpoint)
                    .with_confidence("medium")
                    .with_top10(&["A05"])
                    .with_attack(&["AC-07"])
                    .with_fix("Disable introspection in production or gate it behind auth."),
                );
            }
            Ok(_) => {}
            Err(e) => tracing::debug!(%endpoint, error = %e, "graphql probe skipped"),
        }
        if graphql_mode == GraphqlMode::Full {
            findings.extend(probe_graphql_full(&endpoint, &cfg).await);
        }
    }

    // WebSocket handshakes (opt-in, explicit endpoints only).
    if !opts.ws_urls.is_empty() {
        findings.extend(probe_websockets(opts).await);
    }

    // gRPC server-reflection discovery (opt-in).
    if opts.grpc_reflection {
        let endpoint = opts
            .grpc_endpoint
            .clone()
            .unwrap_or_else(|| target.to_string());
        let cfg = ClientConfig {
            allow_private: opts.allow_private,
            auth: opts.auth.clone(),
            ..ClientConfig::default()
        };
        findings.extend(probe_grpc(&endpoint, &cfg).await);
    }

    // Browser probe (opt-in): render the page, collect rendered-DOM
    // evidence (DOM XSS, screenshot, JS surface, CSP). Discovered links are
    // fed into the spider frontier below.
    let mut browser_frontier: Vec<String> = Vec::new();
    if opts.browser {
        let browser_findings =
            browser::browser_probe(target, &mut browser_frontier, opts.spider_limit).await;
        findings.extend(browser_findings);
    }

    if opts.spider && opts.spider_depth > 0 {
        let client = HttpClient::with_config(ClientConfig {
            allow_private: opts.allow_private,
            auth: opts.auth.clone(),
            ..ClientConfig::default()
        })?;
        // Seed queue from home page + sitemap.
        let home = client.get(target).await?;
        let mut frontier: Vec<String> =
            same_origin_links(&home.final_url, &home.body, opts.spider_limit);
        for link in browser_frontier {
            if !frontier.contains(&link) && frontier.len() < opts.spider_limit {
                frontier.push(link);
            }
        }
        // Authenticated seeds (e.g. post-login landing page) join the
        // crawl front so the authenticated area gets spidered too.
        for seed in &opts.extra_seeds {
            if !frontier.contains(seed) && frontier.len() < opts.spider_limit {
                frontier.push(seed.clone());
            }
        }
        if let Ok(sm) = client.probe_path(target, "/sitemap.xml").await {
            if (200..300).contains(&sm.status) {
                for line in sm.body.lines() {
                    if let Some(url) = line.trim().strip_prefix("<loc>") {
                        let u = url.trim_end_matches("</loc>");
                        if frontier.len() < opts.spider_limit {
                            frontier.push(u.to_string());
                        }
                    }
                }
            }
        }
        // Robots disallow list.
        let mut disallows: Vec<String> = Vec::new();
        if opts.respect_robots {
            if let Ok(robots) = client.probe_path(target, "/robots.txt").await {
                if (200..300).contains(&robots.status) {
                    disallows = parse_robots_disallow(&robots.body);
                    tracing::info!(rules = disallows.len(), "parsed robots.txt");
                }
            }
        }
        frontier.retain(|u| !is_robots_disallowed(u, &disallows));

        let mut seen: HashSet<String> = HashSet::from([target.to_string()]);
        for _depth in 0..opts.spider_depth {
            if frontier.is_empty() {
                break;
            }
            // Cap batch by remaining budget.
            let budget_left = opts
                .spider_limit
                .saturating_sub(seen.len().saturating_sub(1));
            if budget_left == 0 {
                break;
            }
            let batch: Vec<String> = frontier.drain(..frontier.len().min(budget_left)).collect();
            if batch.is_empty() {
                break;
            }

            use futures::stream::{self, StreamExt};
            let concurrency = std::cmp::max(opts.concurrency.max(1), 1);
            let delay = opts.request_delay_ms;
            let opts_c = opts.clone();
            let dis_c = disallows.clone();
            let mut stream = stream::iter(batch.into_iter().map(|link| {
                let opts_c = opts_c.clone();
                let dis_c = dis_c.clone();
                async move {
                    if is_robots_disallowed(&link, &dis_c) {
                        return None;
                    }
                    if delay > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    }
                    match run_checks_on_url(&link, &run_opts(&opts_c, true)).await {
                        Ok(child) => Some((link, child)),
                        Err(e) => {
                            tracing::warn!(%link, error = %e, "spider page skipped");
                            None
                        }
                    }
                }
            }))
            .buffer_unordered(concurrency);
            while let Some(item) = stream.next().await {
                if let Some((link, child)) = item {
                    let is_new = seen.insert(link.clone());
                    if is_new {
                        findings.extend(child);
                        // Next depth: expand from this page's links (best-effort).
                        if let Ok(resp) = client.get(&link).await {
                            if resp.body.len() < 512_000 {
                                for nxt in same_origin_links(&resp.final_url, &resp.body, 10) {
                                    if seen.contains(&nxt) || frontier.contains(&nxt) {
                                        continue;
                                    }
                                    if is_robots_disallowed(&nxt, &disallows) {
                                        continue;
                                    }
                                    if frontier.len() + seen.len() < opts.spider_limit {
                                        frontier.push(nxt);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    report.findings = dedupe(findings);
    report.finish();
    Ok(report)
}

pub async fn scan_openapi(
    base_url: &str,
    openapi_path: &Path,
    opts: &ScanOptions,
) -> Result<RunReport, ScanError> {
    let doc = load_openapi(openapi_path)?;
    let reqs = safe_requests(&doc, base_url)?;
    let mut report = RunReport::start("scan-openapi", base_url);
    let mut findings = Vec::new();
    use futures::stream::{self, StreamExt};
    let concurrency = std::cmp::max(opts.concurrency.max(1), 1);
    let mut stream = stream::iter(reqs.into_iter().take(opts.spider_limit.max(10)).map(|req| {
        let opts_c = opts.clone();
        async move {
            if opts_c.request_delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(opts_c.request_delay_ms)).await;
            }
            match run_checks_on_url(&req.url, &run_opts(&opts_c, true)).await {
                Ok(mut f) => {
                    let _ = &mut f;
                    Some(f)
                }
                Err(e) => {
                    tracing::warn!(url = %req.url, error = %e, "openapi path skipped");
                    None
                }
            }
        }
    }))
    .buffer_unordered(concurrency);
    while let Some(item) = stream.next().await {
        if let Some(mut f) = item {
            findings.append(&mut f);
        }
    }
    report.findings = dedupe(findings);
    report.finish();
    Ok(report)
}

pub async fn scan_flow_url(url: &str, opts: &ScanOptions) -> Result<RunReport, ScanError> {
    // Flow replay: passive-focused assessment of a captured URL
    let mut o = opts.clone();
    o.passive_only = true;
    o.spider = false;
    scan_url(url, &o).await
}

// ---- R7 protocol probes: map probe reports to findings ----

async fn probe_graphql_full(endpoint: &str, cfg: &ClientConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    let report = owsap_http::graphql::probe_graphql_full(endpoint, cfg).await;
    if !report.introspection {
        tracing::debug!(%endpoint, "graphql full probe skipped (no introspection)");
        return out;
    }
    out.push(
        Finding::new(
            "CHK-GRAPHQL-OPERATIONS",
            "GraphQL operation inventory",
            Severity::Info,
            format!(
                "{} queries, {} mutations, {} subscriptions across {} types",
                report.query_fields.len(),
                report.mutation_fields.len(),
                report.subscription_fields.len(),
                report.type_count
            ),
        )
        .with_target(endpoint)
        .with_confidence("high")
        .with_cwe("CWE-200".to_string())
        .with_evidence(format!(
            "queries:{} mutations:{} subs:{} executed:{} no_auth:{}",
            report.query_fields.join(","),
            report.mutation_fields.join(","),
            report.subscription_fields.join(","),
            report.executed.join(","),
            report.no_auth_data.join(",")
        )),
    );
    if !report.mutation_fields.is_empty() {
        out.push(
            Finding::new(
                "CHK-GRAPHQL-MUTATION-EXPOSED",
                "GraphQL mutations introspectable",
                Severity::Medium,
                format!(
                    "Mutation operations exposed via introspection: {}",
                    report.mutation_fields.join(", ")
                ),
            )
            .with_target(endpoint)
            .with_confidence("high")
            .with_cwe("CWE-862".to_string())
            .with_top10(&["A01"])
            .with_attack(&["AC-01"])
            .with_fix("Ensure mutations enforce authorization server-side; OWSAP never executes mutations."),
        );
    }
    if !report.no_auth_data.is_empty() {
        out.push(
            Finding::new(
                "CHK-GRAPHQL-NO-AUTH-QUERY",
                "GraphQL queries return data without auth",
                Severity::Medium,
                format!(
                    "Fields answered without credentials: {}",
                    report.no_auth_data.join(", ")
                ),
            )
            .with_target(endpoint)
            .with_confidence("high")
            .with_cwe("CWE-862".to_string())
            .with_top10(&["A01"])
            .with_attack(&["AC-01"])
            .with_fix("Gate sensitive fields behind authentication/authorization."),
        );
    }
    if report.depth_accepted {
        out.push(
            Finding::new(
                "CHK-GRAPHQL-DEPTH-ABUSE",
                "GraphQL depth limit too permissive",
                Severity::Medium,
                "A 20-deep recursive selection returned data.",
            )
            .with_target(endpoint)
            .with_confidence("medium")
            .with_cwe("CWE-770".to_string())
            .with_top10(&["A04"])
            .with_attack(&["AC-04"])
            .with_fix("Enforce query depth and complexity limits server-side."),
        );
    }
    if report.alias_abuse_accepted {
        out.push(
            Finding::new(
                "CHK-GRAPHQL-ALIAS-ABUSE",
                "GraphQL alias/complexity limit too permissive",
                Severity::Low,
                "A 128-alias selection returned data.",
            )
            .with_target(endpoint)
            .with_confidence("medium")
            .with_cwe("CWE-770".to_string())
            .with_top10(&["A04"])
            .with_attack(&["AC-04"])
            .with_fix("Enforce query complexity limits server-side."),
        );
    }
    out
}

async fn probe_websockets(opts: &ScanOptions) -> Vec<Finding> {
    let mut out = Vec::new();
    let cfg = ClientConfig {
        allow_private: opts.allow_private,
        auth: opts.auth.clone(),
        ..ClientConfig::default()
    };
    for url in &opts.ws_urls {
        let report = owsap_http::ws::probe_websocket(url, &opts.auth, &cfg).await;
        if !report.live() {
            if let Some(e) = &report.error {
                tracing::debug!(%url, error = %e, "websocket probe skipped");
            }
            continue;
        }
        if report.origin_forged_accepted {
            out.push(
                Finding::new(
                    "CHK-WS-ORIGIN-ACCEPTED",
                    "WebSocket accepts forged cross-origin Origin",
                    Severity::Medium,
                    "Handshake succeeded with a cross-origin Origin header (CSWSH surface).",
                )
                .with_target(url)
                .with_confidence("high")
                .with_cwe("CWE-1385".to_string())
                .with_top10(&["A01"])
                .with_attack(&["AC-01"])
                .with_fix("Validate the Origin header server-side on every handshake."),
            );
        }
        if report.unauthenticated_accepted {
            out.push(
                Finding::new(
                    "CHK-WS-NO-AUTH",
                    "WebSocket accepts unauthenticated connections",
                    Severity::Medium,
                    "Handshake succeeded with no credentials.",
                )
                .with_target(url)
                .with_confidence("high")
                .with_cwe("CWE-862".to_string())
                .with_top10(&["A01"])
                .with_attack(&["AC-01"])
                .with_fix("Require authentication before accepting the upgrade."),
            );
        }
        if let Some(proto) = &report.subprotocol_accepted {
            out.push(
                Finding::new(
                    "CHK-WS-SUBPROTOCOL",
                    "WebSocket reflects arbitrary subprotocol",
                    Severity::Info,
                    format!(
                        "Server accepted client-chosen subprotocol '{proto}' without validation."
                    ),
                )
                .with_target(url)
                .with_confidence("medium")
                .with_cwe("CWE-16".to_string())
                .with_fix("Allowlist expected subprotocols server-side."),
            );
        }
        if report.echo_ok {
            out.push(
                Finding::new(
                    "CHK-WS-ECHO-OK",
                    "Authenticated WebSocket echo channel live",
                    Severity::Info,
                    "Authenticated echo probe round-tripped on the channel.",
                )
                .with_target(url)
                .with_evidence("echo-ok"),
            );
        }
    }
    out
}

async fn probe_grpc(endpoint: &str, cfg: &ClientConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    let report = owsap_http::grpc::probe_grpc_reflection(endpoint, cfg).await;
    if !report.reflection {
        if let Some(e) = &report.error {
            tracing::debug!(%endpoint, error = %e, "grpc probe skipped");
        }
        return out;
    }
    let methods: Vec<String> = report.methods.iter().map(|m| m.to_string()).collect();
    out.push(
        Finding::new(
            "CHK-GRPC-REFLECTION-EXPOSED",
            "gRPC server reflection exposed",
            Severity::Medium,
            format!(
                "Reflection listed {} services and {} methods",
                report.services.len(),
                methods.len()
            ),
        )
        .with_target(endpoint)
        .with_confidence("high")
        .with_cwe("CWE-200".to_string())
        .with_top10(&["A05"])
        .with_attack(&["AC-07"])
        .with_evidence(format!(
            "services:{} methods:{}",
            report.services.join(","),
            methods.join(",")
        ))
        .with_fix("Disable grpc reflection in production or gate it behind auth."),
    );
    if report.cleartext {
        out.push(
            Finding::new(
                "CHK-GRPC-CLEARTEXT",
                "gRPC reflection reachable over cleartext HTTP/2",
                Severity::Low,
                "Server answers reflection without TLS (h2c).",
            )
            .with_target(endpoint)
            .with_confidence("high")
            .with_cwe("CWE-319".to_string())
            .with_fix("Require TLS (h2s) for all gRPC endpoints."),
        );
    }
    if report.mtls_likely {
        out.push(
            Finding::new(
                "CHK-GRPC-MTLS-GUIDANCE",
                "gRPC endpoint appears to require mTLS",
                Severity::Info,
                "Server rejected the connection as if a client certificate is required.",
            )
            .with_target(endpoint)
            .with_confidence("low")
            .with_cwe("CWE-295".to_string())
            .with_evidence("mtls-likely"),
        );
    }
    out
}

fn dedupe(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for f in findings {
        let key = format!(
            "{}|{}|{}",
            f.check_id.as_deref().unwrap_or(""),
            f.target.as_deref().unwrap_or(""),
            f.title
        );
        if seen.insert(key) {
            out.push(f);
        }
    }
    out
}

pub fn level_from_str(s: &str) -> Result<CheckLevel, ScanError> {
    Ok(parse_level(s)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_robots_disallow() {
        let robots = "User-agent: *\nDisallow: /admin/\nDisallow: /private/\nAllow: /\n";
        let d = parse_robots_disallow(robots);
        assert_eq!(d, vec!["/admin/".to_string(), "/private/".to_string()]);
    }

    #[test]
    fn robots_disallow_matching() {
        let d = vec!["/admin/".to_string()];
        assert!(is_robots_disallowed("https://example.com/admin/panel", &d));
        assert!(!is_robots_disallowed("https://example.com/public/page", &d));
    }

    #[test]
    fn empty_robots_allows_all() {
        assert!(!is_robots_disallowed("https://example.com/anything", &[]));
    }
}
