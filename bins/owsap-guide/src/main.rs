use anyhow::Result;
use clap::{Parser, Subcommand};
use owsap_catalog::{guide_index, load_top10};
use owsap_checks::{list_checks, parse_level, run_checks_on_url, RunOptions};
use owsap_cli_util::{emit_and_persist, init_tracing, parse_format, validate_http_url_arg};
use owsap_core::RunReport;

#[derive(Parser)]
#[command(name = "owsap-guide", about = "OWSAP guide + check runner", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Guide,
    Risks,
    List {
        #[arg(long, default_value = "L2")]
        level: String,
    },
    Run {
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "L1")]
        level: String,
        #[arg(long)]
        passive_only: bool,
        #[arg(long)]
        allow_private: bool,
        #[arg(long, default_value = "text")]
        format: String,
    },
}

#[tokio::main]
async fn main() {
    init_tracing("owsap_guide=info,owsap_checks=info,owsap_http=info");
    if let Err(e) = run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Guide => print!("{}", guide_index()),
        Commands::Risks => {
            let cat = load_top10()?;
            for r in &cat.risks {
                println!("{}  {}", r.id, r.name);
            }
        }
        Commands::List { level } => {
            let level = parse_level(&level)?;
            let cat = list_checks(Some(level))?;
            for c in &cat.checks {
                println!("{}  [{}] {}", c.id, c.level, c.name);
            }
        }
        Commands::Run {
            target,
            level,
            passive_only,
            allow_private,
            format,
        } => {
            validate_http_url_arg(&target)?;
            let level = parse_level(&level)?;
            let fmt = parse_format(&format)?;
            let findings = run_checks_on_url(
                &target,
                &RunOptions {
                    level,
                    passive_only,
                    include_active: !passive_only,
                    allow_private,
                    ..Default::default()
                },
            )
            .await?;
            let report = RunReport::new("guide-check", &target, findings);
            emit_and_persist(&report, fmt)?;
        }
    }
    Ok(())
}
