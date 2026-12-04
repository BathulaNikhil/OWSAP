//! Intentionally weak training application. Not for production deployment.

use anyhow::{Context, Result};
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use clap::{Parser, Subcommand};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tower_http::trace::TraceLayer;

#[derive(Parser)]
#[command(
    name = "owsap-lab",
    about = "OWSAP training lab (intentionally vulnerable)",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Serve {
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
}

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
}

#[derive(Serialize)]
struct Lesson {
    id: String,
    title: String,
    top10: String,
    path: String,
    goal: String,
}

#[derive(Deserialize)]
struct AttackCatalog {
    #[serde(default)]
    components: Vec<AttackComponent>,
}

#[derive(Deserialize)]
struct AttackComponent {
    id: String,
    name: String,
    summary: String,
    #[serde(default)]
    examples: Vec<String>,
    #[serde(default)]
    related_risks: Vec<String>,
}

#[derive(Serialize)]
struct ThreatCase {
    id: String,
    component_id: String,
    component_name: String,
    summary: String,
    actor: String,
    scenario: String,
    assets: Vec<String>,
    mitigations: Vec<String>,
    top10: Vec<String>,
}

#[derive(Deserialize)]
struct SolveForm {
    lesson_id: String,
    note: String,
}

#[derive(Serialize)]
struct ScoreRow {
    lesson_id: String,
    note: String,
    at: String,
}

const ATTACK_JSON: &str = include_str!("../../../data/attack_components.json");

fn lessons() -> Vec<Lesson> {
    let mut lessons = vec![
        Lesson {
            id: "L-A01".into(),
            title: "Object access without authz".into(),
            top10: "A01".into(),
            path: "/lab/profile?user_id=1".into(),
            goal: "Changing user_id reveals another profile — enforce server-side authz.".into(),
        },
        Lesson {
            id: "L-A02".into(),
            title: "Verbose errors / misconfig".into(),
            top10: "A02".into(),
            path: "/lab/boom".into(),
            goal: "Stack-like errors should not reach clients.".into(),
        },
        Lesson {
            id: "L-A03".into(),
            title: "Supply chain awareness".into(),
            top10: "A03".into(),
            path: "/lab/deps".into(),
            goal: "Pinned dependency list — run owsap audit in real projects.".into(),
        },
        Lesson {
            id: "L-A04".into(),
            title: "Cleartext sensitive field".into(),
            top10: "A04".into(),
            path: "/lab/secret".into(),
            goal: "Sensitive values must not appear in HTML/logs.".into(),
        },
        Lesson {
            id: "L-A05".into(),
            title: "Unsafe query construction demo".into(),
            top10: "A05".into(),
            path: "/lab/search?q=test".into(),
            goal: "Use parameterized queries — never string-build SQL.".into(),
        },
        Lesson {
            id: "L-A06".into(),
            title: "Missing abuse-case design".into(),
            top10: "A06".into(),
            path: "/lab/transfer".into(),
            goal: "Transfers lack rate limits / step-up auth by design.".into(),
        },
        Lesson {
            id: "L-A07".into(),
            title: "Weak session cookie flags".into(),
            top10: "A07".into(),
            path: "/lab/login".into(),
            goal: "Cookies need Secure/HttpOnly/SameSite.".into(),
        },
        Lesson {
            id: "L-A08".into(),
            title: "Unsigned update channel".into(),
            top10: "A08".into(),
            path: "/lab/update".into(),
            goal: "Updates must be signed and integrity-checked.".into(),
        },
        Lesson {
            id: "L-A09".into(),
            title: "Silent security events".into(),
            top10: "A09".into(),
            path: "/lab/admin-action".into(),
            goal: "Admin actions should emit auditable logs/alerts.".into(),
        },
        Lesson {
            id: "L-A10".into(),
            title: "Fail-open exception path".into(),
            top10: "A10".into(),
            path: "/lab/failopen".into(),
            goal: "Authz must fail closed on errors.".into(),
        },
        Lesson {
            id: "L-DOM-XSS".into(),
            title: "DOM XSS via unsafe innerHTML sink".into(),
            top10: "A03".into(),
            path: "/lab/dom-xss?q=hello".into(),
            goal: "URL data written to innerHTML without encoding enables DOM XSS; use textContent or context-aware encoding.".into(),
        },
    ];

    // Focused drills for each OWASP Top 10 category. These are lightweight
    // training pages rather than a second application: each demo page is
    // generated from the lesson metadata so the curriculum stays reviewable
    // in one table.
    let extended: &[(&str, &str, &str, &str)] = &[
        (
            "L-A01-02",
            "Indirect object reference in documents",
            "A01",
            "Direct document IDs expose other users' files without a server-side ownership check.",
        ),
        (
            "L-A01-03",
            "Function-level authorization bypass",
            "A01",
            "Admin-only endpoints must be denied for regular users server-side.",
        ),
        (
            "L-A01-04",
            "Team-scoped data leakage",
            "A01",
            "Membership boundaries must filter records by the authenticated tenant.",
        ),
        (
            "L-A02-02",
            "Directory listing exposure",
            "A02",
            "Directory indexes and debug listings reveal filenames and internal paths.",
        ),
        (
            "L-A02-03",
            "Wildcard CORS policy",
            "A02",
            "Access-Control-Allow-Origin: * lets arbitrary origins read credentialed responses.",
        ),
        (
            "L-A02-04",
            "Default administrator credentials",
            "A02",
            "Vendor/default accounts must be disabled or forced to rotate before first use.",
        ),
        (
            "L-A03-02",
            "Typosquatted dependency",
            "A03",
            "A look-alike package name can deliver malicious code through the supply chain.",
        ),
        (
            "L-A03-03",
            "Unsigned build artifact",
            "A03",
            "Artifacts should be signed and reproducible so tampering is detectable.",
        ),
        (
            "L-A03-04",
            "Compromised CI secret",
            "A03",
            "CI tokens with broad scope let an intruder publish or modify releases.",
        ),
        (
            "L-A04-02",
            "Sensitive data in URL query",
            "A04",
            "Tokens and PII in URLs leak through logs, history, and Referer headers.",
        ),
        (
            "L-A04-03",
            "Predictable session token",
            "A04",
            "Math.random-style tokens are guessable; use a CSPRNG with adequate entropy.",
        ),
        (
            "L-A04-04",
            "Weak password hashing",
            "A04",
            "Fast hashes do not slow offline cracking; use Argon2id, bcrypt, or scrypt.",
        ),
        (
            "L-A05-02",
            "NoSQL injection",
            "A05",
            "Unsanitized JSON query operators can alter authentication or data-selection logic.",
        ),
        (
            "L-A05-03",
            "OS command injection",
            "A05",
            "User input must never be concatenated into shell commands.",
        ),
        (
            "L-A05-04",
            "Server-side template injection",
            "A05",
            "User input used as a template can execute server-side expressions.",
        ),
        (
            "L-A06-02",
            "Client-side price manipulation",
            "A06",
            "Prices and totals must be recalculated server-side from trusted data.",
        ),
        (
            "L-A06-03",
            "Race condition in transfers",
            "A06",
            "Concurrent requests need atomic state changes and idempotency controls.",
        ),
        (
            "L-A06-04",
            "Missing step-up authentication",
            "A06",
            "High-risk actions such as payout changes should require fresh authentication.",
        ),
        (
            "L-A07-02",
            "Session fixation",
            "A07",
            "Session identifiers must rotate after authentication.",
        ),
        (
            "L-A07-03",
            "No logout invalidation",
            "A07",
            "Logout must invalidate the server-side session, not just clear the browser.",
        ),
        (
            "L-A07-04",
            "Long-lived bearer token",
            "A07",
            "Refreshable, short-lived access tokens limit the impact of theft.",
        ),
        (
            "L-A08-02",
            "Unsigned plugin package",
            "A08",
            "Plugins should be signature-checked before installation or execution.",
        ),
        (
            "L-A08-03",
            "Unpinned container image",
            "A08",
            "Floating tags make builds non-reproducible and harder to audit.",
        ),
        (
            "L-A08-04",
            "Missing checksum for downloads",
            "A08",
            "Download integrity checks detect mirror or transport tampering.",
        ),
        (
            "L-A09-02",
            "No failed-login alerting",
            "A09",
            "Authentication failures should be recorded and alerted before account takeover.",
        ),
        (
            "L-A09-03",
            "PII in application logs",
            "A09",
            "Sensitive data in logs expands the blast radius of log access.",
        ),
        (
            "L-A09-04",
            "Security event suppression",
            "A09",
            "Disabling alerts for privilege changes hides attacks from responders.",
        ),
        (
            "L-A10-02",
            "Fail-open authorization API",
            "A10",
            "When an authorization service errors, requests should be denied.",
        ),
        (
            "L-A10-03",
            "Partial transaction commit",
            "A10",
            "Multi-step operations must use transactions or compensating controls.",
        ),
        (
            "L-A10-04",
            "Unsafe fallback on timeout",
            "A10",
            "Timeouts must not silently grant elevated access.",
        ),
        (
            "L-DOM-XSS-02",
            "Stored DOM XSS in comments",
            "A03",
            "Rendering stored comments with innerHTML turns stored data into script execution.",
        ),
        (
            "L-DOM-XSS-03",
            "DOM clobbering via form names",
            "A03",
            "Attacker-controlled IDs and names can shadow application globals.",
        ),
        (
            "L-XSS-02",
            "Reflected XSS in search results",
            "A03",
            "Search terms must be encoded for the HTML context before rendering.",
        ),
        (
            "L-XSS-03",
            "Stored XSS in profile names",
            "A03",
            "Profile fields should be treated as untrusted text, not HTML.",
        ),
        (
            "L-CSRF-02",
            "State-changing GET request",
            "A03",
            "GET endpoints must not change state; use CSRF tokens for mutations.",
        ),
        (
            "L-SSRF-02",
            "Server-side URL fetch",
            "A03",
            "Fetching a user-supplied URL can reach cloud metadata or internal services.",
        ),
        (
            "L-AUTH-02",
            "Unlimited password attempts",
            "A07",
            "Rate limiting and lockout slow credential attacks.",
        ),
        (
            "L-AUTH-03",
            "Account enumeration",
            "A07",
            "Login and reset responses should not reveal whether an account exists.",
        ),
        (
            "L-AUTH-04",
            "Password reset token reuse",
            "A07",
            "Reset tokens must be single-use, short-lived, and bound to the account.",
        ),
        (
            "L-AUTH-05",
            "Missing MFA for admins",
            "A07",
            "Administrative access should require phishing-resistant MFA.",
        ),
    ];
    for (id, title, top10, goal) in extended {
        lessons.push(Lesson {
            id: (*id).into(),
            title: (*title).into(),
            top10: (*top10).into(),
            path: format!("/lab/demo/{id}"),
            goal: (*goal).into(),
        });
    }
    lessons
}

fn init_db() -> Result<Connection> {
    let conn = Connection::open("owsap-lab.sqlite").context("open sqlite")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS scores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            lesson_id TEXT NOT NULL,
            note TEXT NOT NULL,
            at TEXT NOT NULL
        );",
    )
    .context("create scores table")?;
    Ok(conn)
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { port } => serve(port).await,
    }
}

async fn serve(port: u16) -> Result<()> {
    let db = init_db()?;
    let state = AppState {
        db: Arc::new(Mutex::new(db)),
    };
    let app = Router::new()
        .route("/", get(home))
        .route("/health", get(|| async { "ok" }))
        .route("/lessons", get(list_lessons))
        .route("/lab/profile", get(profile))
        .route("/lab/boom", get(boom))
        .route("/lab/search", get(search))
        .route("/lab/login", get(login).post(login_submit))
        .route("/lab/deps", get(|| async { Html::<String>("<h1>Deps</h1><pre>left-pad==0.0.0\nold-lib==1.2.3</pre><p>Training: scan lockfiles with owsap audit.</p>".into()) }))
        .route("/lab/secret", get(|| async { Html::<String>("<h1>Account</h1><p>api_key=sk_live_training_only_not_real</p>".into()) }))
        .route("/lab/transfer", get(|| async { Html::<String>("<h1>Transfer</h1><form>amount<input/><button>Send</button></form><p>No rate limit / step-up auth (insecure design demo).</p>".into()) }))
        .route("/lab/update", get(|| async { Html::<String>("<h1>Update</h1><p>Downloading http://updates.example/app.bin (unsigned)</p>".into()) }))
        .route("/lab/admin-action", get(|| async { Html::<String>("<h1>Admin</h1><p>Deleted user 42 — <em>no security log emitted</em></p>".into()) }))
        .route("/lab/failopen", get(|| async { Html::<String>("<h1>Gate</h1><p>Auth service timeout — allowing request (fail-open demo)</p>".into()) }))
        .route("/lab/dom-xss", get(dom_xss))
        .route("/lab/demo/{id}", get(demo_page))
        .route("/threat-cases", get(threat_cases))
        .route("/api/progress", get(progress))
        .route("/api/reset", post(reset_scores))
        .route("/score", post(score))
        .route("/scoreboard", get(scoreboard))
        .route("/lesson/{id}", get(lesson_page))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    // Bind loopback only — training lab must not be exposed by default.
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    println!("OWSAP lab (TRAINING ONLY) listening on http://{addr}");
    println!("Do not expose this process to untrusted networks.");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    axum::serve(listener, app).await.context("serve")?;
    Ok(())
}

async fn home() -> Html<String> {
    let mut body = String::from(
        r#"<!doctype html><html><head><title>OWSAP Lab</title>
<style>body{font-family:Georgia,serif;max-width:720px;margin:2rem auto;padding:0 1rem;background:#f7f3ea;color:#1c1a16}
.banner{background:#7a1f1f;color:#fff;padding:.75rem 1rem;margin-bottom:1.5rem}
a{color:#0b3d5c}li{margin:.4rem 0}</style></head><body>
<div class="banner"><strong>TRAINING ONLY</strong> — intentionally weak demo. Not for production.</div>
<h1>OWSAP Lab</h1>
<p>Lessons map to Top 10 IDs. Study the weakness, then mark it solved with a remediation note.</p>
<ul>"#,
    );
    for l in lessons() {
        body.push_str(&format!(
            "<li><a href=\"/lesson/{}\">{}</a> [{}] — <code>{}</code></li>",
            l.id, l.title, l.top10, l.path
        ));
    }
    body.push_str(
        "</ul><p><a href=\"/scoreboard\">Scoreboard</a> · <a href=\"/lessons\">JSON lessons</a> · <a href=\"/threat-cases\">Threat cases</a></p></body></html>",
    );
    Html(body)
}

async fn list_lessons() -> Json<Vec<Lesson>> {
    Json(lessons())
}

async fn demo_page(Path(id): Path<String>) -> axum::response::Response {
    let Some(lesson) = lessons().into_iter().find(|lesson| lesson.id == id) else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Html("<h1>Unknown demo</h1>".to_string()),
        )
            .into_response();
    };
    Html(format!(
        r#"<!doctype html><html><body style="font-family:Georgia,serif;max-width:720px;margin:2rem auto">
<div style="background:#7a1f1f;color:#fff;padding:.75rem">TRAINING ONLY</div>
<h1>{}</h1>
<p><strong>Lesson:</strong> {} · <strong>Top 10:</strong> {}</p>
<p>{}</p>
<p>This is an intentionally simplified drill. Open the demo path when one
exists, run the corresponding OWSAP scan, and record the remediation you
would apply in production.</p>
<p><a href="/lesson/{}">Back to lesson</a> · <a href="/">Home</a></p></body></html>"#,
        html_escape(&lesson.title),
        html_escape(&lesson.id),
        html_escape(&lesson.top10),
        html_escape(&lesson.goal),
        html_escape(&lesson.id)
    ))
    .into_response()
}

async fn threat_cases() -> Json<Vec<ThreatCase>> {
    Json(generate_threat_cases())
}

fn generate_threat_cases() -> Vec<ThreatCase> {
    let catalog: AttackCatalog = serde_json::from_str(ATTACK_JSON).unwrap_or(AttackCatalog {
        components: Vec::new(),
    });
    catalog
        .components
        .into_iter()
        .map(|component| {
            let (actor, scenario, assets, mitigations) = threat_case_details(&component);
            ThreatCase {
                component_id: component.id.clone(),
                component_name: component.name.clone(),
                summary: component.summary.clone(),
                top10: component.related_risks.clone(),
                id: format!("TC-{}", component.id),
                actor: actor.to_string(),
                scenario,
                assets: assets.iter().map(|s| s.to_string()).collect(),
                mitigations: mitigations.iter().map(|s| s.to_string()).collect(),
            }
        })
        .collect()
}

fn threat_case_details(
    component: &AttackComponent,
) -> (
    &'static str,
    String,
    &'static [&'static str],
    &'static [&'static str],
) {
    match component.id.as_str() {
        "AC-01" => (
            "External attacker",
            "Attacker supplies crafted search or directory input so the application interprets it as a query or command."
                .to_string(),
            &["Search API", "User records", "File service"],
            &["Parameterized queries", "Allow-list validation", "Least-privilege database accounts"],
        ),
        "AC-02" => (
            "Authenticated low-privilege user",
            "User changes an object identifier or calls an administrative endpoint to read or modify another tenant's data."
                .to_string(),
            &["Profiles", "Documents", "Administrative actions"],
            &["Server-side object authorization", "Tenant-scoped queries", "Deny-by-default policies"],
        ),
        "AC-03" => (
            "External attacker",
            "Attacker reuses stolen credentials or a fixed session identifier to impersonate a legitimate user."
                .to_string(),
            &["Login flow", "Session cookies", "Password recovery"],
            &["MFA", "Session rotation", "Rate limiting and anomaly detection"],
        ),
        "AC-04" => (
            "External attacker",
            "Attacker stores or reflects markup that executes script in a victim's browser using the application's origin."
                .to_string(),
            &["Comments", "Profile fields", "DOM preview panes"],
            &["Context-aware output encoding", "CSP", "Text-node rendering instead of innerHTML"],
        ),
        "AC-05" => (
            "Network observer or malicious insider",
            "Sensitive data crosses an unencrypted channel or is protected by predictable tokens and weak hashes."
                .to_string(),
            &["API keys", "Account credentials", "Session tokens"],
            &["TLS everywhere", "CSPRNG tokens", "Argon2id password hashing"],
        ),
        "AC-06" => (
            "External attacker",
            "Attacker discovers debug endpoints, verbose errors, default credentials, or an overly permissive CORS policy."
                .to_string(),
            &["Admin consoles", "Error pages", "Cross-origin APIs"],
            &["Hardened defaults", "Generic errors", "Explicit CORS allow lists"],
        ),
        "AC-07" => (
            "Abusive authenticated user",
            "User exploits missing rate limits, atomicity, or step-up authentication in a financial or identity workflow."
                .to_string(),
            &["Transfers", "Payout settings", "High-risk account changes"],
            &["Threat-model abuse cases", "Idempotency and transactions", "Step-up authentication"],
        ),
        "AC-08" => (
            "Supply-chain attacker",
            "A malicious dependency, unsigned update, or compromised build artifact changes code that runs in production."
                .to_string(),
            &["Dependencies", "Release artifacts", "CI/CD runners"],
            &["Pinned and audited dependencies", "Signed artifacts", "Least-privilege CI secrets"],
        ),
        "AC-09" => (
            "Intruder or malicious insider",
            "Sensitive actions occur without logs or alerts, allowing abuse to continue undetected."
                .to_string(),
            &["Audit logs", "Alert pipelines", "Log storage"],
            &["Structured security logging", "Alerting on critical events", "Log redaction and access control"],
        ),
        "AC-10" => (
            "External attacker",
            "An internal failure is exposed to users or causes the application to continue with elevated privileges."
                .to_string(),
            &["Authorization services", "Transactions", "Error handlers"],
            &["Fail-closed handlers", "Generic client errors", "Transactional state transitions"],
        ),
        _ => (
            "External attacker",
            format!(
                "An attacker uses {} to reach a sensitive application function.",
                component.examples.join(", ")
            ),
            &["Application data", "Application functions"],
            &["Input validation", "Server-side authorization", "Security monitoring"],
        ),
    }
}

async fn lesson_page(Path(id): Path<String>) -> Html<String> {
    let Some(l) = lessons().into_iter().find(|x| x.id == id) else {
        return Html("<h1>Unknown lesson</h1>".into());
    };
    Html(format!(
        r#"<!doctype html><html><body style="font-family:Georgia,serif;max-width:720px;margin:2rem auto">
<div style="background:#7a1f1f;color:#fff;padding:.75rem">TRAINING ONLY</div>
<h1>{}</h1>
<p><strong>Top 10:</strong> {}</p>
<p>{}</p>
<p>Open demo: <a href="{}">{}</a></p>
<form method="post" action="/score">
<input type="hidden" name="lesson_id" value="{}" />
<label>Remediation note<br/><textarea name="note" rows="4" cols="60" required></textarea></label><br/>
<button type="submit">Mark solved</button>
</form>
<p><a href="/">Home</a></p></body></html>"#,
        l.title, l.top10, l.goal, l.path, l.path, l.id
    ))
}

async fn profile(
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Html<String> {
    let uid = q.get("user_id").cloned().unwrap_or_else(|| "1".into());
    let name = match uid.as_str() {
        "1" => "Alice (you)",
        "2" => "Bob (another user)",
        "3" => "Admin",
        _ => "Unknown",
    };
    Html(format!(
        "<h1>Profile</h1><p>user_id={} → {}</p><p><em>Broken access control demo: no authz check.</em></p>",
        uid, name
    ))
}

async fn dom_xss() -> Html<String> {
    Html(
        r#"<h1>DOM XSS lab</h1>
<p>This page intentionally writes URL-controlled data to <code>innerHTML</code>.</p>
<div id="preview"></div>
<script>
const params = new URLSearchParams(window.location.search);
const payload = params.get('q') || params.get('owsap_probe') || window.location.hash.slice(1) || '';
document.getElementById('preview').innerHTML = payload;
</script>"#
            .into(),
    )
}

async fn boom() -> Html<String> {
    Html(
        "<h1>Error</h1><pre>thread 'main' panicked at 'demo boom'\\nsrc/lab.rs:42:5\\nnote: TRAINING ONLY stack-like text</pre>"
            .into(),
    )
}

async fn search(
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Html<String> {
    let term = q.get("q").cloned().unwrap_or_default();
    let demo_sql = format!("SELECT id, title FROM articles WHERE title LIKE '%{term}%'");
    Html(format!(
        "<h1>Search demo</h1><p>Unsafe pattern illustration:</p><pre>{}</pre><p>Use parameterized queries in real apps.</p>",
        html_escape(&demo_sql)
    ))
}

async fn login() -> axum::response::Response {
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
    // Form-login target for authenticated-crawl drills. The GET response
    // deliberately sets a weak session cookie (A07 lesson) and renders a
    // form with a hidden CSRF token.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_static("session=demo-training-token; Path=/"),
    );
    (
        StatusCode::OK,
        headers,
        Html(r#"<h1>Login</h1><form method="post" action="/lab/login"><input type="hidden" name="csrf_token" value="csrf-training-token"><input name="username"><input name="password" type="password"><button>Log in</button></form><p>Training creds: demo / demo</p>"#.to_string()),
    )
        .into_response()
}

async fn login_submit(
    Form(form): Form<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::response::Redirect;
    let ok = form.get("username").is_some_and(|u| u == "demo")
        && form.get("password").is_some_and(|p| p == "demo")
        && form
            .get("csrf_token")
            .is_some_and(|t| t == "csrf-training-token");
    if !ok {
        return (StatusCode::UNAUTHORIZED, Html("bad credentials")).into_response();
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_static("session=demo-training-token; Path=/; HttpOnly"),
    );
    (StatusCode::FOUND, headers, Redirect::to("/lab/profile")).into_response()
}

async fn score(State(state): State<AppState>, Form(form): Form<SolveForm>) -> Html<String> {
    let at = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let write = (|| -> Result<()> {
        let db = state
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        db.execute(
            "INSERT INTO scores (lesson_id, note, at) VALUES (?1, ?2, ?3)",
            params![form.lesson_id, form.note, at],
        )?;
        Ok(())
    })();

    if let Err(e) = write {
        return Html(format!(
            "<h1>Error</h1><p>{}</p>",
            html_escape(&e.to_string())
        ));
    }
    Html(format!(
        "<h1>Recorded</h1><p>Lesson {} marked with your remediation note.</p><p><a href=\"/scoreboard\">Scoreboard</a></p>",
        html_escape(&form.lesson_id)
    ))
}

async fn scoreboard(State(state): State<AppState>) -> Html<String> {
    let rows = (|| -> Result<Vec<ScoreRow>> {
        let db = state
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        let mut stmt =
            db.prepare("SELECT lesson_id, note, at FROM scores ORDER BY id DESC LIMIT 50")?;
        let mapped = stmt.query_map([], |row| {
            Ok(ScoreRow {
                lesson_id: row.get(0)?,
                note: row.get(1)?,
                at: row.get(2)?,
            })
        })?;
        Ok(mapped.filter_map(Result::ok).collect())
    })();

    match rows {
        Ok(rows) => {
            let mut html = String::from("<h1>Scoreboard</h1><ul>");
            for r in rows {
                html.push_str(&format!(
                    "<li><strong>{}</strong> at {} — {}</li>",
                    html_escape(&r.lesson_id),
                    html_escape(&r.at),
                    html_escape(&r.note)
                ));
            }
            html.push_str("</ul><p><a href=\"/\">Home</a></p>");
            Html(html)
        }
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
        .replace('"', "&quot;")
}

async fn progress(State(state): State<AppState>) -> Json<serde_json::Value> {
    let solved = {
        let db = state.db.lock().ok();
        if let Some(db) = db {
            let mut stmt = db.prepare("SELECT DISTINCT lesson_id FROM scores").ok();
            if let Some(ref mut stmt) = stmt {
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .ok()
                    .map(|m| m.filter_map(Result::ok).collect::<Vec<_>>())
                    .unwrap_or_default();
                rows
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    };
    Json(serde_json::json!({
        "lessons": lessons().len(),
        "solved": solved,
    }))
}

async fn reset_scores(State(state): State<AppState>) -> Html<String> {
    if let Ok(db) = state.db.lock() {
        let _ = db.execute("DELETE FROM scores", []);
    }
    Html("<h1>Scoreboard reset</h1><p><a href='/'>Home</a></p>".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lessons_include_dom_xss_demo() {
        let lessons = lessons();
        assert!(lessons
            .iter()
            .any(|lesson| lesson.id == "L-DOM-XSS" && lesson.path == "/lab/dom-xss?q=hello"));
    }

    #[test]
    fn lesson_curriculum_has_fifty_unique_lessons() {
        let lessons = lessons();
        assert!(lessons.len() >= 50, "expected at least 50 lessons");
        let mut ids: Vec<_> = lessons.iter().map(|lesson| lesson.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), lessons.len(), "lesson IDs must be unique");
    }

    #[test]
    fn threat_cases_cover_attack_components() {
        let cases = generate_threat_cases();
        assert!(
            cases.len() >= 10,
            "expected threat cases for every component"
        );
        for case in cases {
            assert!(case.id.starts_with("TC-AC-"));
            assert!(!case.scenario.is_empty());
            assert!(!case.assets.is_empty());
            assert!(!case.mitigations.is_empty());
        }
    }
}
