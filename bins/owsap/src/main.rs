use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use owsap_asvs::{load_masvs, load_samm, score_asvs, score_samm_maturity};
use owsap_audit_lib::audit_path;
use owsap_catalog::{find_attack, find_risk, guide_index, load_attacks, load_top10};
use owsap_checks::{
    list_checks, load_baseline, parse_level, run_checks_on_url, save_baseline,
    validate_catalog_kinds, RunOptions, SessionRefresher,
};
use owsap_cli_util::{
    emit_and_persist, exit_for_report, init_tracing, parse_fail_on, parse_format,
    validate_http_url_arg,
};
use owsap_config::{load_config, write_default_config, OwsapConfig};
use owsap_core::{create_project, list_projects, list_runs, load_project, load_run, RunReport};
use owsap_http::{
    perform_form_login, AuthProfile, ClientConfig, FormLoginConfig, FormLoginStepConfig,
};
use owsap_proxy_lib::{flow_to_target_url, list_flows, load_flow};
use owsap_scan_lib::{
    level_from_str, scan_flow_url, scan_openapi, scan_url, GraphqlMode, ScanOptions,
};
use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Parser)]
#[command(
    name = "owsap",
    about = "OWSAP production AppSec platform CLI",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Foundation,
    ListRisks,
    ShowRisk {
        id: String,
    },
    ListAttacks,
    ShowAttack {
        id: String,
    },
    Guide,
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    Project {
        #[command(subcommand)]
        cmd: ProjectCmd,
    },
    Check {
        #[command(subcommand)]
        cmd: CheckCmd,
    },
    Scan {
        #[command(subcommand)]
        cmd: ScanCmd,
    },
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    Score {
        #[command(subcommand)]
        cmd: ScoreCmd,
    },
    Baseline {
        #[command(subcommand)]
        cmd: BaselineCmd,
    },
    Lab {
        #[command(subcommand)]
        cmd: LabCmd,
    },
    Proxy {
        #[command(subcommand)]
        cmd: ProxyCmd,
    },
    Console {
        #[command(subcommand)]
        cmd: ConsoleCmd,
    },
    Plugin {
        #[command(subcommand)]
        cmd: PluginCmd,
    },
    Report {
        #[command(subcommand)]
        cmd: ReportCmd,
    },
    /// Cross-run vulnerability tracking: dedupe, status, trends, exports.
    Vulns {
        #[command(subcommand)]
        cmd: VulnsCmd,
    },
}

/// Webhook notification options shared by check / scan / audit.
#[derive(Args, Clone, Default)]
struct WebhookArgs {
    /// POST a run summary (no evidence) to this URL when the run ends.
    /// Prefer the OWSAP_WEBHOOK_URL env var: the URL is a credential and
    /// command-line arguments are visible to other local users.
    #[arg(long, env = "OWSAP_WEBHOOK_URL", hide_env_values = true)]
    webhook: Option<String>,
    /// Payload format: slack | jira | generic.
    #[arg(long, default_value = "slack", value_parser = ["slack", "jira", "generic"])]
    webhook_format: String,
    /// Allow the webhook to target loopback/private addresses.
    #[arg(long)]
    webhook_allow_private: bool,
}

#[derive(Subcommand)]
enum VulnsCmd {
    /// List deduplicated findings.
    List {
        /// Filter: new | accepted | fixed.
        #[arg(long)]
        status: Option<String>,
        /// Minimum severity: info|low|medium|high|critical.
        #[arg(long)]
        min_severity: Option<String>,
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Per-run counts over time, grouped by check, top10 or severity.
    Trends {
        #[arg(long, default_value = "severity")]
        by: String,
        /// Number of most recent runs to include.
        #[arg(long, default_value_t = 10)]
        last: usize,
    },
    /// Set a finding's triage status (e.g. accept a risk).
    Status {
        fingerprint: String,
        /// new | accepted | fixed.
        status: String,
    },
    /// Export a stored run: defectdojo-json | defectdojo-csv | github-comment.
    Export {
        /// Run id (defaults to the latest run).
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long, default_value = "defectdojo-json")]
        format: String,
        /// Write to this file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    Init {
        #[arg(long, default_value = ".owsap/config.toml")]
        path: PathBuf,
    },
    Validate,
}

#[derive(Subcommand)]
enum ProjectCmd {
    Create {
        name: String,
        #[arg(long)]
        target: Vec<String>,
    },
    List,
    Show {
        id: String,
    },
}

// Parsed exactly once at startup, so variant size is irrelevant here.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum CheckCmd {
    List {
        #[arg(long, default_value = "L2")]
        level: String,
    },
    Validate,
    Run {
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "L1")]
        level: String,
        #[arg(long)]
        passive_only: bool,
        #[arg(long)]
        allow_private: bool,
        #[arg(long)]
        auth_profile: Option<String>,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long, default_value = "text")]
        format: String,
        #[arg(long, default_value = "medium")]
        fail_on: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        concurrency: Option<usize>,
        #[command(flatten)]
        notify: WebhookArgs,
        #[command(flatten)]
        trust: TrustArgs,
    },
}

#[derive(Subcommand)]
enum ScanCmd {
    Url {
        url: String,
        #[arg(long)]
        passive_only: bool,
        #[arg(long, default_value = "L1")]
        level: String,
        #[arg(long, default_value_t = false)]
        no_spider: bool,
        #[arg(long)]
        allow_private: bool,
        #[arg(long)]
        auth_profile: Option<String>,
        #[arg(long, default_value = "text")]
        format: String,
        #[arg(long, default_value = "medium")]
        fail_on: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        concurrency: Option<usize>,
        #[arg(long)]
        allow_graphql: bool,
        /// GraphQL probing depth: off|basic|full. `full` enumerates
        /// operations and runs safe read-only fuzz (depth/alias/authz);
        /// mutations are never executed.
        #[arg(long, default_value = "off")]
        graphql_mode: String,
        #[arg(long)]
        graphql_endpoint: Option<String>,
        /// WebSocket endpoints to probe (ws:// or wss://; repeatable).
        #[arg(long = "ws-url")]
        ws_url: Vec<String>,
        /// Run gRPC server-reflection discovery.
        #[arg(long)]
        grpc_reflection: bool,
        #[arg(long)]
        grpc_endpoint: Option<String>,
        /// Run the headless-browser probe (rendered DOM, screenshot,
        /// JS surface, Ajax spider-lite). Requires the `browser` build
        /// feature; ignored otherwise.
        #[arg(long)]
        browser: bool,
        #[command(flatten)]
        notify: WebhookArgs,
        #[command(flatten)]
        trust: TrustArgs,
    },
    Openapi {
        #[arg(long)]
        base_url: String,
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        allow_private: bool,
        #[arg(long, default_value = "text")]
        format: String,
        #[arg(long, default_value = "medium")]
        fail_on: String,
        #[command(flatten)]
        notify: WebhookArgs,
    },
    Flow {
        flow_id: String,
        #[arg(long)]
        allow_private: bool,
        #[arg(long, default_value = "text")]
        format: String,
        #[arg(long, default_value = "medium")]
        fail_on: String,
        #[command(flatten)]
        notify: WebhookArgs,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    Path {
        path: PathBuf,
        #[arg(long)]
        offline: bool,
        #[arg(long, default_value_t = 40)]
        max_packages: usize,
        #[arg(long, default_value = "text")]
        format: String,
        #[arg(long, default_value = "high")]
        fail_on: String,
        #[command(flatten)]
        notify: WebhookArgs,
    },
}

#[derive(Subcommand)]
enum ScoreCmd {
    Asvs {
        #[arg(long, default_value = "L1")]
        level: String,
        #[arg(long)]
        run_id: Option<String>,
    },
    Samm {
        #[arg(long)]
        run_id: Option<String>,
    },
    Masvs {
        #[arg(long)]
        run_id: Option<String>,
    },
}

#[derive(Subcommand)]
enum BaselineCmd {
    Show {
        #[arg(long, default_value = ".owsap/baseline.txt")]
        path: PathBuf,
    },
    Update {
        #[arg(long)]
        run_id: String,
        #[arg(long, default_value = ".owsap/baseline.txt")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum LabCmd {
    Serve {
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
    Verify {
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
}

#[derive(Subcommand)]
enum ProxyCmd {
    Serve {
        #[arg(long, default_value_t = 8088)]
        port: u16,
    },
    Flows,
}

#[derive(Subcommand)]
enum ConsoleCmd {
    Serve {
        #[arg(long, default_value_t = 7420)]
        port: u16,
    },
}

/// Registry-installed plugins to load for this run. Installed plugins are
/// verified at install time but never execute unless named here.
#[derive(Args, Clone, Default)]
struct TrustArgs {
    /// Load this registry-installed plugin (repeatable). Its file hash is
    /// re-verified first; a modified plugin is refused.
    #[arg(long = "trust-plugin", value_name = "NAME")]
    trust_plugin: Vec<String>,
}

#[derive(Args, Clone)]
struct RegistryArgs {
    /// Registry base URL (overrides `plugin_registry` in config).
    #[arg(long, env = "OWSAP_PLUGIN_REGISTRY")]
    registry: Option<String>,
    /// Allow a loopback/private registry.
    #[arg(long)]
    allow_private: bool,
}

#[derive(Subcommand)]
enum PluginCmd {
    /// List plugins configured in `plugins = [...]`.
    List,
    /// Search the plugin registry.
    Search {
        query: Option<String>,
        #[command(flatten)]
        reg: RegistryArgs,
    },
    /// Download, verify (sha256 + ed25519) and install a plugin. It is
    /// not loaded until you pass `--trust-plugin <name>` to a scan.
    Add {
        name: String,
        #[arg(long)]
        version: Option<String>,
        #[command(flatten)]
        reg: RegistryArgs,
    },
    /// List registry-installed plugins.
    Installed,
    /// Remove a registry-installed plugin.
    Remove { name: String },
}

#[derive(Subcommand)]
enum ReportCmd {
    List,
    Show {
        run_id: String,
        #[arg(long, default_value = "text")]
        format: String,
    },
}

#[tokio::main]
async fn main() {
    init_tracing(
        "owsap=info,owsap_http=info,owsap_checks=info,owsap_scan_lib=info,owsap_audit_lib=info",
    );
    if let Err(err) = run().await {
        tracing::error!(error = %err, "command failed");
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cfg = load_config().unwrap_or_default();
    let cli = Cli::parse();
    match cli.command {
        Commands::Foundation => {
            println!("OWSAP {}", env!("CARGO_PKG_VERSION"));
            println!("Production AppSec platform — check/scan/audit/score/lab/proxy/console");
        }
        Commands::ListRisks => {
            let cat = load_top10()?;
            for risk in &cat.risks {
                println!("  {}  {}", risk.id, risk.name);
            }
        }
        Commands::ShowRisk { id } => {
            let cat = load_top10()?;
            let risk = find_risk(&cat, &id)?;
            println!("{} — {}\n{}", risk.id, risk.name, risk.summary);
        }
        Commands::ListAttacks => {
            let cat = load_attacks()?;
            for c in &cat.components {
                println!("  {}  {}", c.id, c.name);
            }
        }
        Commands::ShowAttack { id } => {
            let cat = load_attacks()?;
            let c = find_attack(&cat, &id)?;
            println!("{} — {}\n{}", c.id, c.name, c.summary);
        }
        Commands::Guide => print!("{}", guide_index()),
        Commands::Config { cmd } => match cmd {
            ConfigCmd::Init { path } => {
                write_default_config(&path)?;
                println!("wrote {}", path.display());
            }
            ConfigCmd::Validate => {
                let c = load_config()?;
                c.validate()?;
                println!("config ok");
            }
        },
        Commands::Project { cmd } => match cmd {
            ProjectCmd::Create { name, target } => {
                let p = create_project(name, target)?;
                println!("{}  {}", p.id, p.name);
            }
            ProjectCmd::List => {
                for p in list_projects()? {
                    println!("{}  {} ({} targets)", p.id, p.name, p.targets.len());
                }
            }
            ProjectCmd::Show { id } => {
                let p = load_project(&id)?;
                println!("{}", serde_json::to_string_pretty(&p)?);
            }
        },
        Commands::Check { cmd } => match cmd {
            CheckCmd::List { level } => {
                let level = parse_level(&level)?;
                let mut cat = list_checks(Some(level))?;
                if !cfg.plugins.is_empty() {
                    owsap_plugin::merge_plugins(&mut cat, &cfg.plugins);
                }
                println!("{} checks", cat.checks.len());
                for c in &cat.checks {
                    println!("  {}  [{}/{}] {}", c.id, c.level, c.mode, c.name);
                }
            }
            CheckCmd::Validate => {
                let cat = owsap_catalog::load_checks()?;
                validate_catalog_kinds(&cat)?;
                println!("catalog ok ({} checks)", cat.checks.len());
            }
            CheckCmd::Run {
                target,
                level,
                passive_only,
                allow_private,
                auth_profile,
                baseline,
                format,
                fail_on,
                project,
                concurrency,
                notify,
                trust,
            } => {
                validate_http_url_arg(&target)?;
                let plugin_paths = plugin_paths_with_trusted(&cfg, &trust)?;
                let allow_private = allow_private || cfg.allow_private;
                let fmt = parse_format(&format.or_default_format(&cfg))?;
                let fail = parse_fail_on(&fail_on.or_default_fail(&cfg))?;
                let (auth, _post_login, session_refresher) =
                    auth_from_cfg(&cfg, auth_profile.as_deref()).await;
                let findings = run_checks_on_url(
                    &target,
                    &RunOptions {
                        level: parse_level(&level)?,
                        passive_only,
                        include_active: !passive_only,
                        allow_private,
                        request_delay_ms: cfg.request_delay_ms,
                        auth,
                        session_refresher,
                        baseline_ids: baseline
                            .as_ref()
                            .map(|p| load_baseline(p))
                            .unwrap_or_default(),
                        soft404_hashes: HashSet::new(),
                        concurrency: concurrency.unwrap_or(cfg.concurrency),
                        plugin_paths,
                    },
                )
                .await?;
                let mut report = RunReport::new("check", &target, findings);
                if let Some(pid) = project {
                    report.set_project_id(Some(pid));
                }
                // Attach ASVS/SAMM/MASVS coverage sections to persisted markdown.
                let sections = coverage_sections(&report);
                let dir = {
                    let d = owsap_report::persist_run(&report)?;
                    if !sections.is_empty() {
                        let md = owsap_report::to_markdown_with_scores(&report, &sections);
                        std::fs::write(d.join("report.md"), md)?;
                    }
                    owsap_report::print_report(&report, fmt)?;
                    eprintln!("saved: {}", d.join("report.json").display());
                    d
                };
                let _ = dir;
                send_webhook(&notify, &report).await;
                exit_for_report(&report, fail);
            }
        },
        Commands::Scan { cmd } => match cmd {
            ScanCmd::Url {
                url,
                passive_only,
                level,
                no_spider,
                allow_private,
                auth_profile,
                format,
                fail_on,
                project,
                concurrency,
                allow_graphql,
                graphql_mode,
                graphql_endpoint,
                ws_url,
                grpc_reflection,
                grpc_endpoint,
                browser,
                notify,
                trust,
            } => {
                validate_http_url_arg(&url)?;
                let plugin_paths = plugin_paths_with_trusted(&cfg, &trust)?;
                let fmt = parse_format(&format.or_default_format(&cfg))?;
                let fail = parse_fail_on(&fail_on.or_default_fail(&cfg))?;
                let (auth, post_login_url, session_refresher) =
                    auth_from_cfg(&cfg, auth_profile.as_deref()).await;
                let opts = ScanOptions {
                    passive_only,
                    level: level_from_str(&level)?,
                    spider: !no_spider,
                    spider_limit: cfg.spider_limit,
                    allow_private: allow_private || cfg.allow_private,
                    request_delay_ms: cfg.request_delay_ms,
                    auth,
                    session_refresher,
                    extra_seeds: post_login_url.into_iter().collect(),
                    concurrency: concurrency.unwrap_or(cfg.concurrency),
                    allow_graphql: allow_graphql || cfg.allow_graphql,
                    graphql_mode: GraphqlMode::parse(if graphql_mode == "off" {
                        cfg.graphql_mode.as_deref().unwrap_or(&graphql_mode)
                    } else {
                        graphql_mode.as_str()
                    })
                    .map_err(|e| anyhow::anyhow!(e))?,
                    graphql_endpoint,
                    ws_urls: ws_url,
                    grpc_reflection: grpc_reflection || cfg.grpc_reflection,
                    grpc_endpoint,
                    plugin_paths,
                    browser,
                    ..ScanOptions::default()
                };
                let mut report = scan_url(&url, &opts).await?;
                if let Some(pid) = project {
                    report.set_project_id(Some(pid));
                }
                // Attach ASVS/SAMM/MASVS coverage sections to persisted markdown.
                let sections = coverage_sections(&report);
                let dir = {
                    let d = owsap_report::persist_run(&report)?;
                    if !sections.is_empty() {
                        let md = owsap_report::to_markdown_with_scores(&report, &sections);
                        std::fs::write(d.join("report.md"), md)?;
                    }
                    owsap_report::print_report(&report, fmt)?;
                    eprintln!("saved: {}", d.join("report.json").display());
                    d
                };
                let _ = dir;
                send_webhook(&notify, &report).await;
                exit_for_report(&report, fail);
            }
            ScanCmd::Openapi {
                base_url,
                spec,
                allow_private,
                format,
                fail_on,
                notify,
            } => {
                validate_http_url_arg(&base_url)?;
                let fmt = parse_format(&format)?;
                let fail = parse_fail_on(&fail_on)?;
                let opts = ScanOptions {
                    allow_private: allow_private || cfg.allow_private,
                    spider_limit: cfg.spider_limit,
                    request_delay_ms: cfg.request_delay_ms,
                    ..ScanOptions::default()
                };
                let report = scan_openapi(&base_url, &spec, &opts).await?;
                emit_and_persist(&report, fmt)?;
                send_webhook(&notify, &report).await;
                exit_for_report(&report, fail);
            }
            ScanCmd::Flow {
                flow_id,
                allow_private,
                format,
                fail_on,
                notify,
            } => {
                let flow = load_flow(&flow_id)?;
                let url = flow_to_target_url(&flow).context("flow missing URL")?;
                validate_http_url_arg(&url)?;
                let fmt = parse_format(&format)?;
                let fail = parse_fail_on(&fail_on)?;
                let opts = ScanOptions {
                    allow_private: allow_private || cfg.allow_private,
                    ..ScanOptions::default()
                };
                let report = scan_flow_url(&url, &opts).await?;
                emit_and_persist(&report, fmt)?;
                send_webhook(&notify, &report).await;
                exit_for_report(&report, fail);
            }
        },
        Commands::Audit { cmd } => match cmd {
            AuditCmd::Path {
                path,
                offline,
                max_packages,
                format,
                fail_on,
                notify,
            } => {
                let fmt = parse_format(&format)?;
                let fail = parse_fail_on(&fail_on)?;
                let report = audit_path(&path, offline, max_packages).await?;
                // Write CycloneDX alongside report
                let pkgs = owsap_audit_lib::collect_packages(&path).unwrap_or_default();
                let comps: Vec<_> = pkgs
                    .iter()
                    .map(|p| (p.ecosystem.clone(), p.name.clone(), p.version.clone()))
                    .collect();
                let dir = emit_and_persist(&report, fmt)?;
                let bom = owsap_report::to_cyclonedx(&comps);
                std::fs::write(
                    dir.join("sbom.cdx.json"),
                    serde_json::to_string_pretty(&bom)?,
                )?;
                send_webhook(&notify, &report).await;
                exit_for_report(&report, fail);
            }
        },
        Commands::Score { cmd } => match cmd {
            ScoreCmd::Asvs { level, run_id } => {
                let report = match run_id {
                    Some(id) => load_run(&id)?,
                    None => {
                        let ids = list_runs()?;
                        let id = ids.last().context("no runs; pass --run-id")?;
                        load_run(id)?
                    }
                };
                let score = score_asvs(&report, &level)?;
                println!(
                    "ASVS {} coverage: {}/{} ({:.1}%)",
                    score.level,
                    score.covered,
                    score.total,
                    score.percent()
                );
                if !score.unmet.is_empty() {
                    println!("Unmet:");
                    for u in score.unmet {
                        println!("  {u}");
                    }
                }
            }
            ScoreCmd::Samm { run_id } => {
                let report = match run_id {
                    Some(id) => load_run(&id)?,
                    None => {
                        let ids = list_runs()?;
                        let id = ids.last().context("no runs; pass --run-id")?;
                        load_run(id)?
                    }
                };
                let score = score_samm_maturity(&report)?;
                println!(
                    "SAMM maturity: average {:.2}/5 across {}/{} scored practices",
                    score.average_level, score.scored, score.total
                );
                if !score.unmet.is_empty() {
                    // Print unmet with human-readable practice names.
                    let cat = load_samm()?;
                    let names: std::collections::HashMap<&str, String> = cat
                        .practices
                        .iter()
                        .map(|p| (p.id.as_str(), format!("[{}] {}", p.stream, p.practice)))
                        .collect();
                    println!("Unmet:");
                    for u in &score.unmet {
                        match names.get(u.as_str()) {
                            Some(name) => println!("  {u}  {name}"),
                            None => println!("  {u}"),
                        }
                    }
                }
            }
            ScoreCmd::Masvs { run_id } => {
                let report = match run_id {
                    Some(id) => load_run(&id)?,
                    None => {
                        let ids = list_runs()?;
                        let id = ids.last().context("no runs; pass --run-id")?;
                        load_run(id)?
                    }
                };
                let score = owsap_asvs::score_masvs(&report)?;
                println!(
                    "MASVS coverage: {}/{} ({:.1}%)",
                    score.covered,
                    score.total,
                    score.percent()
                );
                if !score.unmet.is_empty() {
                    let cat = load_masvs()?;
                    let names: std::collections::HashMap<&str, String> = cat
                        .controls
                        .iter()
                        .map(|c| (c.id.as_str(), c.title.clone()))
                        .collect();
                    println!("Unmet:");
                    for u in &score.unmet {
                        match names.get(u.as_str()) {
                            Some(name) => println!("  {u}  {name}"),
                            None => println!("  {u}"),
                        }
                    }
                }
            }
        },
        Commands::Baseline { cmd } => match cmd {
            BaselineCmd::Show { path } => {
                for id in load_baseline(&path) {
                    println!("{id}");
                }
            }
            BaselineCmd::Update { run_id, path } => {
                let report = load_run(&run_id)?;
                let ids: Vec<_> = report
                    .findings
                    .iter()
                    .filter_map(|f| f.check_id.clone())
                    .collect();
                save_baseline(&path, &ids)?;
                println!("wrote {} ({} ids)", path.display(), ids.len());
            }
        },
        Commands::Lab { cmd } => match cmd {
            LabCmd::Serve { port } => std::process::exit(spawn_bin(
                "owsap-lab",
                &["serve", "--port", &port.to_string()],
            )?),
            LabCmd::Verify { port } => {
                let url = format!("http://127.0.0.1:{port}/health");
                let client = reqwest::Client::new();
                let body = client.get(&url).send().await?.text().await?;
                if body.trim() != "ok" {
                    bail!("lab health failed: {body}");
                }
                let lessons = client
                    .get(format!("http://127.0.0.1:{port}/lessons"))
                    .send()
                    .await?
                    .json::<serde_json::Value>()
                    .await?;
                let n = lessons.as_array().map(|a| a.len()).unwrap_or(0);
                if n < 10 {
                    bail!("expected >=10 lessons, got {n}");
                }
                println!("lab ok ({n} lessons)");
            }
        },
        Commands::Proxy { cmd } => match cmd {
            ProxyCmd::Serve { port } => std::process::exit(spawn_bin(
                "owsap-proxy",
                &["serve", "--port", &port.to_string()],
            )?),
            ProxyCmd::Flows => {
                for id in list_flows()? {
                    println!("{id}");
                }
            }
        },
        Commands::Console { cmd } => match cmd {
            ConsoleCmd::Serve { port } => {
                std::process::exit(spawn_bin("owsap-console", &["--port", &port.to_string()])?)
            }
        },
        Commands::Plugin { cmd } => match cmd {
            PluginCmd::List => {
                if cfg.plugins.is_empty() {
                    println!("(no plugins configured)");
                }
                for p in &cfg.plugins {
                    match owsap_plugin::load_plugin_checks(p) {
                        Ok(defs) => println!("{}  ({} checks)", p.display(), defs.len()),
                        Err(e) => println!("{}  (load error: {e})", p.display()),
                    }
                }
            }
            PluginCmd::Search { query, reg } => {
                let rc = registry_config(&cfg, &reg)?;
                let hits = owsap_registry::search(&rc, query.as_deref().unwrap_or("")).await?;
                if hits.is_empty() {
                    println!("no matching plugins");
                }
                for e in hits {
                    let here = if e.artifacts.contains_key(&rc.platform) {
                        ""
                    } else {
                        "  (no build for this platform)"
                    };
                    println!("{} {}  {}{here}", e.name, e.version, e.description);
                }
            }
            PluginCmd::Add { name, version, reg } => {
                let rc = registry_config(&cfg, &reg)?;
                let rec = owsap_registry::install(&rc, &name, version.as_deref()).await?;
                println!(
                    "installed {} {} (sha256 {}, signed by key {})",
                    rec.name, rec.version, rec.sha256, rec.key_id
                );
                println!(
                    "not loaded yet: run scans with --trust-plugin {} to enable it",
                    rec.name
                );
            }
            PluginCmd::Installed => {
                let list = owsap_registry::installed(&owsap_registry::default_install_dir())?;
                if list.is_empty() {
                    println!("(no registry plugins installed)");
                }
                for p in list {
                    println!(
                        "{} {}  key={}  {}",
                        p.name,
                        p.version,
                        p.key_id,
                        p.path.display()
                    );
                }
            }
            PluginCmd::Remove { name } => {
                owsap_registry::remove(&owsap_registry::default_install_dir(), &name)?;
                println!("removed {name}");
            }
        },
        Commands::Report { cmd } => match cmd {
            ReportCmd::List => {
                for id in list_runs()? {
                    println!("{id}");
                }
            }
            ReportCmd::Show { run_id, format } => {
                let report = load_run(&run_id)?;
                owsap_report::print_report(&report, parse_format(&format)?)?;
            }
        },
        Commands::Vulns { cmd } => run_vulns(cmd)?,
    }
    Ok(())
}

/// Registry client settings from config + flags. Trusted keys come only
/// from the config file, never from flags or env (trust anchors).
fn registry_config(
    cfg: &OwsapConfig,
    reg: &RegistryArgs,
) -> Result<owsap_registry::RegistryConfig> {
    let base = reg
        .registry
        .clone()
        .or_else(|| cfg.plugin_registry.clone())
        .context("no registry configured (set plugin_registry in config or pass --registry)")?;
    let mut rc = owsap_registry::RegistryConfig::new(base, cfg.plugin_trusted_keys.clone());
    rc.allow_private = reg.allow_private;
    Ok(rc)
}

/// Configured plugins plus any `--trust-plugin` registry plugins, each
/// re-verified against its recorded hash right before loading.
fn plugin_paths_with_trusted(cfg: &OwsapConfig, trust: &TrustArgs) -> Result<Vec<PathBuf>> {
    let mut paths = cfg.plugins.clone();
    let dir = owsap_registry::default_install_dir();
    for name in &trust.trust_plugin {
        paths.push(owsap_registry::verified_path(&dir, name)?);
    }
    Ok(paths)
}

/// Deliver the run summary to the configured webhook, if any.
///
/// A delivery failure is reported on stderr but never changes the exit
/// code: the scan result (and `--fail-on` gate) is what CI acts on. The
/// URL is never printed because it is a credential.
async fn send_webhook(args: &WebhookArgs, report: &RunReport) {
    let Some(url) = args.webhook.as_deref().filter(|u| !u.is_empty()) else {
        return;
    };
    let format = match args
        .webhook_format
        .parse::<owsap_vulns::webhook::WebhookFormat>()
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("webhook skipped: {e}");
            return;
        }
    };
    match owsap_vulns::webhook::notify(url, format, report, args.webhook_allow_private).await {
        Ok(status) => eprintln!("webhook delivered (HTTP {status})"),
        Err(e) => eprintln!("webhook failed: {e}"),
    }
}

/// `owsap vulns ...` — operates on `.owsap/vulns/store.json` and stored runs.
fn run_vulns(cmd: VulnsCmd) -> Result<()> {
    use owsap_vulns::{export, Status, TrendBy, VulnStore};
    let dir = owsap_vulns::default_dir();
    match cmd {
        VulnsCmd::List {
            status,
            min_severity,
            format,
        } => {
            let status = status.map(|s| s.parse::<Status>()).transpose()?;
            let min = match min_severity {
                Some(s) => Some(
                    owsap_report::severity_from_str(&s)
                        .with_context(|| format!("invalid severity '{s}'"))?,
                ),
                None => None,
            };
            let store = VulnStore::load(&dir)?;
            let mut rows: Vec<_> = store
                .vulns
                .values()
                .filter(|v| status.is_none_or(|s| v.status == s))
                .filter(|v| {
                    min.is_none_or(|m| {
                        owsap_report::severity_from_str(&v.severity).is_some_and(|sv| sv >= m)
                    })
                })
                .collect();
            rows.sort_by(|a, b| {
                owsap_report::severity_from_str(&b.severity)
                    .cmp(&owsap_report::severity_from_str(&a.severity))
                    .then_with(|| a.fingerprint.cmp(&b.fingerprint))
            });
            match format.as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rows)?),
                "text" => {
                    if rows.is_empty() {
                        println!("no tracked vulnerabilities");
                    }
                    for v in rows {
                        println!(
                            "{}  {:<8} {:<8} x{:<3} {}  {}  [{}]",
                            v.fingerprint,
                            v.severity,
                            v.status,
                            v.count,
                            v.check_id,
                            v.title,
                            v.target
                        );
                    }
                }
                other => bail!("invalid format '{other}' (expected text|json)"),
            }
        }
        VulnsCmd::Trends { by, last } => {
            let by: TrendBy = by.parse().map_err(|e: String| anyhow::anyhow!(e))?;
            let store = VulnStore::load(&dir)?;
            if store.trends.is_empty() {
                println!("no runs recorded yet");
                return Ok(());
            }
            let start = store.trends.len().saturating_sub(last.max(1));
            println!("runs (oldest → newest):");
            for p in &store.trends[start..] {
                println!("  {}  total={}  {}", p.at.date(), p.total, p.run_id);
            }
            for (group, counts) in owsap_vulns::trend_table(&store, by, last) {
                let cells: Vec<String> = counts.iter().map(|c| c.to_string()).collect();
                println!("{group:<28} {}", cells.join(" "));
            }
        }
        VulnsCmd::Status {
            fingerprint,
            status,
        } => {
            let status: Status = status.parse()?;
            owsap_vulns::set_status(&dir, &fingerprint, status)?;
            println!("{fingerprint} -> {status}");
        }
        VulnsCmd::Export {
            run_id,
            format,
            output,
        } => {
            let id = match run_id {
                Some(id) => id,
                None => list_runs()?
                    .last()
                    .cloned()
                    .context("no runs; pass --run-id")?,
            };
            let report = load_run(&id)?;
            let body = match format.as_str() {
                "defectdojo-json" => {
                    serde_json::to_string_pretty(&export::defectdojo_json(&report))?
                }
                "defectdojo-csv" => export::defectdojo_csv(&report),
                "github-comment" => export::github_comment(&report),
                other => bail!(
                    "invalid format '{other}' (expected defectdojo-json|defectdojo-csv|github-comment)"
                ),
            };
            match output {
                Some(path) => {
                    std::fs::write(&path, body)?;
                    eprintln!("wrote {}", path.display());
                }
                None => println!("{body}"),
            }
        }
    }
    Ok(())
}

/// API/mobile runs are the ones that should receive SAMM/MASVS sections in
/// `report.md`; ordinary web scans only get ASVS.
fn report_has_api_or_mobile_signal(report: &owsap_core::RunReport) -> bool {
    let tool = report.meta.tool.to_ascii_lowercase();
    let target = report.meta.target.to_ascii_lowercase();
    if tool.contains("openapi") || tool.contains("api") {
        return true;
    }
    if target.contains("/api/") || target.contains("/api") || target.contains("/graphql") {
        return true;
    }
    report.findings.iter().any(|f| {
        f.top10.iter().any(|t| {
            t.starts_with("API")
                || (t.starts_with('M')
                    && t.len() >= 2
                    && t.chars().nth(1).is_some_and(|c| c.is_ascii_digit()))
        })
    })
}

/// Build report coverage sections for ASVS, SAMM and MASVS.
/// Scoring is best-effort: a failed score simply omits its section.
fn coverage_sections(report: &owsap_core::RunReport) -> Vec<owsap_report::CoverageSummary> {
    let mut sections = Vec::new();
    if let Ok(s) = owsap_asvs::score_asvs(report, "L2") {
        sections.push(owsap_report::CoverageSummary {
            name: format!("ASVS {}", s.level),
            unmet_label: "ASVS requirements".into(),
            total: s.total,
            covered: s.covered,
            unmet: s.unmet,
        });
    }
    if report_has_api_or_mobile_signal(report) {
        if let Ok(s) = owsap_asvs::score_samm(report) {
            sections.push(owsap_report::CoverageSummary {
                name: "SAMM".into(),
                unmet_label: "SAMM practices".into(),
                total: s.total,
                covered: s.covered,
                unmet: s.unmet,
            });
        }
        if let Ok(s) = owsap_asvs::score_masvs(report) {
            sections.push(owsap_report::CoverageSummary {
                name: "MASVS".into(),
                unmet_label: "MASVS controls".into(),
                total: s.total,
                covered: s.covered,
                unmet: s.unmet,
            });
        }
    }
    sections
}

/// Build a refresher that repeats the configured form login when the
/// scanner decides the current session has expired.
fn form_login_refresher(
    client_cfg: ClientConfig,
    login: FormLoginConfig,
    username: String,
    password: String,
) -> SessionRefresher {
    SessionRefresher::new(move || {
        let client_cfg = client_cfg.clone();
        let login = login.clone();
        let username = username.clone();
        let password = password.clone();
        Box::pin(async move {
            let result = perform_form_login(&client_cfg, &login, &username, &password).await?;
            Ok(Some(result.auth))
        })
    })
}

/// Resolve an auth profile into a runtime [`AuthProfile`] plus, when the
/// profile uses form login, the post-login landing URL (an authenticated
/// spider seed). Form login failures warn and fall back to the static
/// cookie/basic credentials from the profile.
async fn auth_from_cfg(
    cfg: &OwsapConfig,
    id: Option<&str>,
) -> (AuthProfile, Option<String>, Option<SessionRefresher>) {
    let Some(id) = id else {
        return (AuthProfile::default(), None, None);
    };
    let Some(p) = cfg.auth_profile(id) else {
        return (AuthProfile::default(), None, None);
    };
    let mut headers = Vec::new();
    for h in &p.headers {
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut profile = AuthProfile {
        headers,
        cookie: p.cookie.clone(),
        basic: match (&p.basic_user, &p.basic_pass) {
            (Some(u), Some(pw)) => Some((u.clone(), pw.clone())),
            _ => None,
        },
    };
    if let Some(jar) = &p.cookie_jar {
        let updated = profile.clone().with_cookie_jar(jar);
        match updated {
            Ok(next) => profile = next,
            Err(e) => tracing::warn!(jar = %jar.display(), error = %e, "cookie jar load failed"),
        }
    }
    // Form login (authenticated crawl). Credentials never reach logs:
    // `perform_form_login` errors are free of credential material.
    if let (Some(login_url), Some(username), Some(password)) =
        (&p.login_url, &p.username, &p.password)
    {
        let client_cfg = ClientConfig {
            allow_private: cfg.allow_private,
            ..ClientConfig::default()
        };
        let login = FormLoginConfig {
            login_url: login_url.clone(),
            username_field: p
                .username_field
                .clone()
                .unwrap_or_else(|| "username".into()),
            password_field: p
                .password_field
                .clone()
                .unwrap_or_else(|| "password".into()),
            steps: p
                .multi_steps
                .iter()
                .map(|s| FormLoginStepConfig {
                    login_url: s.url.clone(),
                    username_field: s
                        .username_field
                        .clone()
                        .unwrap_or_else(|| "username".into()),
                    password_field: s
                        .password_field
                        .clone()
                        .unwrap_or_else(|| "password".into()),
                    username: s.username.clone().or_else(|| Some(username.clone())),
                    password: s.password.clone().or_else(|| Some(password.clone())),
                })
                .collect(),
        };
        let refresher = form_login_refresher(
            client_cfg.clone(),
            login.clone(),
            username.clone(),
            password.clone(),
        );
        match perform_form_login(&client_cfg, &login, username, password).await {
            Ok(result) => return (result.auth, result.post_login_url, Some(refresher)),
            Err(e) => {
                tracing::warn!(profile = id, error = %e, "form login failed; continuing without session")
            }
        }
    }
    (profile, None, None)
}

fn spawn_bin(name: &str, args: &[&str]) -> Result<i32> {
    let exe =
        sibling_binary(name).with_context(|| format!("{name} not found; build the workspace"))?;
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    Ok(child.wait()?.code().unwrap_or(1))
}

fn sibling_binary(name: &str) -> Option<PathBuf> {
    let current = env::current_exe().ok()?;
    let dir = current.parent()?;
    [
        dir.join(format!("{name}.exe")),
        dir.join(name),
        Path::new("target")
            .join("debug")
            .join(format!("{name}.exe")),
        Path::new("target").join("debug").join(name),
        Path::new("target")
            .join("release")
            .join(format!("{name}.exe")),
        Path::new("target").join("release").join(name),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

trait OrDefaultCfg {
    fn or_default_format(&self, cfg: &OwsapConfig) -> String;
    fn or_default_fail(&self, cfg: &OwsapConfig) -> String;
}

impl OrDefaultCfg for String {
    fn or_default_format(&self, cfg: &OwsapConfig) -> String {
        if self == "text" {
            cfg.report_format.clone()
        } else {
            self.clone()
        }
    }
    fn or_default_fail(&self, cfg: &OwsapConfig) -> String {
        if self == "medium" || self == "high" {
            // keep explicit CLI defaults; config used when matching common defaults
            if self == "medium" {
                cfg.fail_on.clone()
            } else {
                self.clone()
            }
        } else {
            self.clone()
        }
    }
}
