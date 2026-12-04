use anyhow::{Context, Result};
use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use owsap_cli_util::init_tracing;
use owsap_core::{list_projects, list_runs, load_project, load_run};
use owsap_report::to_markdown;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Parser)]
#[command(name = "owsap-console", about = "OWSAP loopback ops console", version)]
struct Cli {
    #[arg(long, default_value_t = 7420)]
    port: u16,
}

#[derive(Deserialize)]
struct ScanRequest {
    url: String,
    #[serde(default)]
    passive_only: bool,
    #[serde(default)]
    level: String,
}

#[derive(Deserialize)]
struct AuditRequest {
    path: String,
    #[serde(default)]
    offline: bool,
}

#[derive(Serialize)]
struct TriggerResponse {
    run_id: String,
    report_url: String,
    findings: usize,
}

#[tokio::main]
async fn main() {
    init_tracing("owsap_console=info");
    if let Err(e) = run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let cfg = owsap_config::load_config().unwrap_or_default();
    if cfg.console_token.is_some() {
        tracing::info!("console token enforcement enabled");
    }
    let app = Router::new()
        .route("/", get(home))
        .route(
            "/api/projects",
            get(|| async { Json(list_projects().unwrap_or_default()) }),
        )
        .route(
            "/api/runs",
            get(|| async { Json(list_runs().unwrap_or_default()) }),
        )
        .route("/api/scan", post(api_scan))
        .route("/api/audit", post(api_audit))
        .route("/api/trends", get(api_trends))
        .route("/trends", get(trends_page))
        .route("/runs/{id}", get(run_page))
        .route("/runs/{id}/sarif", get(run_sarif))
        .route("/projects/{id}", get(project_page))
        .layer(axum::middleware::from_fn(auth_guard));
    let addr = SocketAddr::from(([127, 0, 0, 1], cli.port));
    println!("OWSAP console on http://{addr} (loopback only)");
    let listener = tokio::net::TcpListener::bind(addr).await.context("bind")?;
    axum::serve(listener, app).await.context("serve")?;
    Ok(())
}

/// Token the loopback console requires from `Authorization: Bearer <token>`
/// on `/api/*` requests. Loaded from the config file per request (cheap,
/// always up to date) — see `owsap config init`.
fn expected_token() -> Option<String> {
    owsap_config::load_config()
        .map(|c| c.console_token)
        .unwrap_or_default()
}

fn token_allowed(headers: &axum::http::HeaderMap) -> bool {
    let Some(expected) = expected_token() else {
        return true;
    };
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.strip_prefix("Bearer ").unwrap_or(s).to_string());
    provided.as_deref() == Some(expected.as_str())
}

async fn api_scan(Json(req): Json<ScanRequest>) -> axum::response::Response {
    let url = req.url.trim().to_string();
    if url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "url required"})),
        )
            .into_response();
    }
    let level_owned = if req.level.is_empty() {
        "L1".to_string()
    } else {
        req.level.clone()
    };
    let lvl = match owsap_scan_lib::level_from_str(&level_owned) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };
    let cfg = owsap_config::load_config().unwrap_or_default();
    let opts = owsap_scan_lib::ScanOptions {
        passive_only: req.passive_only,
        level: lvl,
        allow_private: cfg.allow_private,
        request_delay_ms: cfg.request_delay_ms,
        spider_limit: cfg.spider_limit,
        concurrency: cfg.concurrency,
        allow_graphql: cfg.allow_graphql,
        plugin_paths: cfg.plugins.clone(),
        ..owsap_scan_lib::ScanOptions::default()
    };
    // Spawn with owned data so the trigger runs on an isolated task.
    let task = tokio::task::spawn(async move { scan_url_owned(url, opts).await });
    let report = match task.await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };
    let asvs = owsap_asvs::score_asvs(&report, "L2").ok();
    if let Err(e) = owsap_report::persist_run(&report) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response();
    }
    if let Some(s) = asvs {
        let summary = owsap_report::AsvsSummary {
            level: s.level,
            total: s.total,
            covered: s.covered,
            unmet: s.unmet,
        };
        if let Ok(dir) = owsap_core::ensure_runs_root() {
            let md = owsap_report::to_markdown_with_asvs(&report, Some(&summary));
            let _ = std::fs::write(dir.join(&report.meta.id).join("report.md"), md);
        }
    }
    let n = report.findings.len();
    let id = report.meta.id.clone();
    (
        StatusCode::OK,
        Json(TriggerResponse {
            run_id: id.clone(),
            report_url: format!("/runs/{id}"),
            findings: n,
        }),
    )
        .into_response()
}

async fn scan_url_owned(
    url: String,
    opts: owsap_scan_lib::ScanOptions,
) -> Result<owsap_core::RunReport, owsap_scan_lib::ScanError> {
    owsap_scan_lib::scan_url(&url, &opts).await
}

async fn auth_guard(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if request.uri().path().starts_with("/api/") && !token_allowed(request.headers()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    next.run(request).await
}

async fn api_audit(Json(req): Json<AuditRequest>) -> axum::response::Response {
    let path = std::path::PathBuf::from(req.path.trim());
    if req.path.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "path required"})),
        )
            .into_response();
    }
    let offline = req.offline;
    let task = tokio::task::spawn(async move { audit_path_owned(path, offline).await });
    let report = match task.await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };
    if let Err(e) = owsap_report::persist_run(&report) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let n = report.findings.len();
    (
        StatusCode::OK,
        Json(TriggerResponse {
            run_id: report.meta.id.clone(),
            report_url: format!("/runs/{}", report.meta.id),
            findings: n,
        }),
    )
        .into_response()
}

async fn audit_path_owned(
    path: std::path::PathBuf,
    offline: bool,
) -> Result<owsap_core::RunReport, owsap_audit_lib::AuditError> {
    owsap_audit_lib::audit_path(&path, offline, 40).await
}

async fn home() -> Html<String> {
    let projects = list_projects().unwrap_or_default();
    let runs = list_runs().unwrap_or_default();
    let cfg = owsap_config::load_config().unwrap_or_default();
    let mut html = String::from(
        "<!doctype html><html><body style='font-family:Georgia,serif;max-width:900px;margin:2rem auto'>\
         <h1>OWSAP Console</h1><p>Local ops UI — loopback only.</p>",
    );
    html.push_str(&format!(
        "<p>Config: concurrency={} spider_limit={} fail_on={} plugins={}</p>\
         <p><i>API: POST /api/scan {{\"url\":\"https://example.com\"}} · POST /api/audit {{\"path\":\".\",\"offline\":true}}</i></p>\
         <h2>Projects</h2><ul>",
        cfg.concurrency, cfg.spider_limit, cfg.fail_on, cfg.plugins.len()
    ));
    for p in projects {
        html.push_str(&format!(
            "<li><a href=\"/projects/{}\">{}</a> ({} targets)</li>",
            p.id,
            html_escape(&p.name),
            p.targets.len()
        ));
    }
    html.push_str(
        "</ul><p><a href=\"/trends\">Trends &amp; tracked vulnerabilities</a></p><h2>Runs</h2><ul>",
    );
    for id in runs.into_iter().rev().take(50) {
        html.push_str(&format!(
            "<li><a href=\"/runs/{id}\">{id}</a> · <a href=\"/runs/{id}/sarif\">SARIF</a></li>"
        ));
    }
    html.push_str("</ul></body></html>");
    Html(html)
}

#[derive(Deserialize)]
struct TrendQuery {
    /// `severity` (default), `check` or `top10`.
    #[serde(default)]
    by: Option<String>,
    /// Number of most recent runs (default 10).
    #[serde(default)]
    last: Option<usize>,
}

/// Trend data as JSON: per-run totals, grouped counts, tracked vulns.
fn trends_json(
    store: &owsap_vulns::VulnStore,
    by: owsap_vulns::TrendBy,
    last: usize,
) -> serde_json::Value {
    let start = store.trends.len().saturating_sub(last.max(1));
    let runs: Vec<_> = store.trends[start..]
        .iter()
        .map(|p| {
            serde_json::json!({
                "run_id": p.run_id,
                "at": p.at.date().to_string(),
                "total": p.total,
            })
        })
        .collect();
    let groups: Vec<_> = owsap_vulns::trend_table(store, by, last)
        .into_iter()
        .map(|(group, counts)| serde_json::json!({ "group": group, "counts": counts }))
        .collect();
    let mut status = std::collections::BTreeMap::<String, usize>::new();
    for v in store.vulns.values() {
        *status.entry(v.status.to_string()).or_default() += 1;
    }
    serde_json::json!({ "runs": runs, "groups": groups, "status": status })
}

async fn api_trends(
    axum::extract::Query(q): axum::extract::Query<TrendQuery>,
) -> axum::response::Response {
    let by = match q.by.as_deref().unwrap_or("severity").parse() {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response()
        }
    };
    match owsap_vulns::VulnStore::load(&owsap_vulns::default_dir()) {
        Ok(store) => Json(trends_json(&store, by, q.last.unwrap_or(10))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn trends_page() -> Html<String> {
    let mut html = String::from(
        "<!doctype html><html><body style='font-family:Georgia,serif;max-width:900px;margin:2rem auto'>\
         <p><a href='/'>Home</a></p><h1>Trends</h1>",
    );
    match owsap_vulns::VulnStore::load(&owsap_vulns::default_dir()) {
        Err(e) => html.push_str(&format!("<p>Error: {}</p>", html_escape(&e.to_string()))),
        Ok(store) if store.trends.is_empty() => html.push_str("<p>No runs recorded yet.</p>"),
        Ok(store) => {
            let data = trends_json(&store, owsap_vulns::TrendBy::Severity, 10);
            html.push_str("<h2>Findings by severity (last 10 runs)</h2><table border='1' cellpadding='4'><tr><th>severity</th>");
            for r in data["runs"].as_array().into_iter().flatten() {
                html.push_str(&format!(
                    "<th>{}</th>",
                    html_escape(r["at"].as_str().unwrap_or(""))
                ));
            }
            html.push_str("</tr>");
            for g in data["groups"].as_array().into_iter().flatten() {
                html.push_str(&format!(
                    "<tr><td>{}</td>",
                    html_escape(g["group"].as_str().unwrap_or(""))
                ));
                for c in g["counts"].as_array().into_iter().flatten() {
                    html.push_str(&format!("<td>{}</td>", c));
                }
                html.push_str("</tr>");
            }
            html.push_str("</table><h2>Tracked vulnerabilities</h2><table border='1' cellpadding='4'>\
                <tr><th>id</th><th>severity</th><th>status</th><th>seen</th><th>check</th><th>title</th><th>target</th></tr>");
            for v in store.vulns.values() {
                html.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    html_escape(&v.fingerprint),
                    html_escape(&v.severity),
                    v.status,
                    v.count,
                    html_escape(&v.check_id),
                    html_escape(&v.title),
                    html_escape(&v.target),
                ));
            }
            html.push_str("</table>");
        }
    }
    html.push_str("</body></html>");
    Html(html)
}

async fn run_page(Path(id): Path<String>) -> Html<String> {
    match load_run(&id) {
        Ok(r) => Html(format!(
            "<!doctype html><html><body style='font-family:Georgia,serif;max-width:900px;margin:2rem auto'>\
             <p><a href='/'>Home</a> · <a href='/runs/{}/sarif'>SARIF</a></p><pre>{}</pre></body></html>",
            html_escape(&id),
            html_escape(&to_markdown(&r))
        )),
        Err(e) => Html(format!("<h1>Error</h1><p>{}</p>", html_escape(&e.to_string()))),
    }
}

async fn run_sarif(Path(id): Path<String>) -> impl IntoResponse {
    match load_run(&id) {
        Ok(r) => (StatusCode::OK, Json(owsap_report::to_sarif(&r))).into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn project_page(Path(id): Path<String>) -> Html<String> {
    match load_project(&id) {
        Ok(p) => Html(format!(
            "<h1>{}</h1><p>id={} </p><pre>{}</pre><p><a href='/'>Home</a></p>",
            html_escape(&p.name),
            html_escape(&p.id),
            html_escape(&serde_json::to_string_pretty(&p).unwrap_or_default())
        )),
        Err(e) => Html(format!(
            "<h1>Error</h1><p>{}</p>",
            html_escape(&e.to_string())
        )),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trends_json_shape() {
        let mut store = owsap_vulns::VulnStore::default();
        let mut f = owsap_core::Finding::new("CHK-A", "A", owsap_core::Severity::High, "s");
        f.target = Some("https://x.test/".into());
        let report = owsap_core::RunReport::new("scan", "https://x.test/", vec![f]);
        store.ingest_report(&report);
        let v = trends_json(&store, owsap_vulns::TrendBy::Severity, 5);
        assert_eq!(v["runs"][0]["total"], 1);
        assert_eq!(v["groups"][0]["group"], "high");
        assert_eq!(v["groups"][0]["counts"][0], 1);
        assert_eq!(v["status"]["new"], 1);
    }

    #[test]
    fn token_enforcement_rules() {
        // Without a configured token everything is allowed (loopback UI).
        // With a token (via config file) we cannot inject one in-unit, so
        // just verify the helper degrades to allowed when none is set on a
        // clean config. (CI console-smoke covers live endpoints.)
        if expected_token().is_none() {
            assert!(token_allowed(&axum::http::HeaderMap::new()));
        }
    }
}
