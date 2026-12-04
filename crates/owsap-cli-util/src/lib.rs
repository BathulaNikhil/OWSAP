use anyhow::{bail, Context, Result};
use owsap_core::{RunReport, Severity};
use owsap_report::{persist_run, print_report, severity_from_str, OutputFormat};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

/// Initialize structured logging. `RUST_LOG` overrides defaults.
pub fn init_tracing(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

pub fn parse_format(s: &str) -> Result<OutputFormat> {
    OutputFormat::parse(s)
        .with_context(|| format!("unknown output format '{s}' (text|json|markdown)"))
}

pub fn parse_fail_on(s: &str) -> Result<Severity> {
    severity_from_str(s)
        .with_context(|| format!("unknown fail-on severity '{s}' (critical|high|medium|low|info)"))
}

pub fn emit_and_persist(report: &RunReport, format: OutputFormat) -> Result<PathBuf> {
    let dir = persist_run(report).context("failed to persist run report")?;
    print_report(report, format).context("failed to print report")?;
    tracing::info!(run_id = %report.meta.id, path = %dir.display(), "report saved");
    eprintln!("saved: {}", dir.join("report.json").display());
    Ok(dir)
}

pub fn exit_for_report(report: &RunReport, fail_on: Severity) -> ! {
    let code = report.ci_exit_code(fail_on);
    if code != 0 {
        tracing::warn!(?fail_on, "fail-on threshold met");
    }
    std::process::exit(code);
}

pub fn validate_http_url_arg(url: &str) -> Result<()> {
    let parsed = url::Url::parse(url).context("invalid target URL")?;
    match parsed.scheme() {
        "http" | "https" => Ok(()),
        other => bail!("unsupported URL scheme '{other}' (only http/https)"),
    }
}

// Re-export Url parse dependency lightly via anyhow contexts — callers use owsap-http for SSRF.
