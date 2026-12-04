use anyhow::Result;
use clap::Parser;
use owsap_audit_lib::audit_path;
use owsap_cli_util::{
    emit_and_persist, exit_for_report, init_tracing, parse_fail_on, parse_format,
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "owsap-audit", about = "OWSAP dependency audit", version)]
struct Cli {
    path: PathBuf,
    #[arg(long)]
    offline: bool,
    #[arg(long, default_value_t = 40)]
    max_packages: usize,
    #[arg(long, default_value = "text")]
    format: String,
    #[arg(long, default_value = "high")]
    fail_on: String,
}

#[tokio::main]
async fn main() {
    init_tracing("owsap_audit=info,owsap_audit_lib=info");
    if let Err(e) = run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let fmt = parse_format(&cli.format)?;
    let fail = parse_fail_on(&cli.fail_on)?;
    let report = audit_path(&cli.path, cli.offline, cli.max_packages).await?;
    emit_and_persist(&report, fmt)?;
    exit_for_report(&report, fail);
}
