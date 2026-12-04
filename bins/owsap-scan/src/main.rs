use anyhow::Result;
use clap::Parser;
use owsap_cli_util::{
    emit_and_persist, exit_for_report, init_tracing, parse_fail_on, parse_format,
    validate_http_url_arg,
};
use owsap_scan_lib::{level_from_str, scan_url, GraphqlMode, ScanOptions};

#[derive(Parser)]
#[command(name = "owsap-scan", about = "OWSAP DAST-lite scanner", version)]
struct Cli {
    url: String,
    #[arg(long)]
    passive_only: bool,
    #[arg(long, default_value = "L1")]
    level: String,
    #[arg(long, default_value_t = false)]
    no_spider: bool,
    #[arg(long)]
    allow_private: bool,
    /// Run the headless-browser probe (rendered DOM, screenshot, JS
    /// surface, Ajax spider-lite). Requires the `browser` build feature.
    #[arg(long)]
    browser: bool,
    /// GraphQL probing depth: off|basic|full.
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
    #[arg(long, default_value = "text")]
    format: String,
    #[arg(long, default_value = "medium")]
    fail_on: String,
}

#[tokio::main]
async fn main() {
    init_tracing("owsap_scan=info,owsap_scan_lib=info,owsap_http=info");
    if let Err(e) = run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    validate_http_url_arg(&cli.url)?;
    let fmt = parse_format(&cli.format)?;
    let fail = parse_fail_on(&cli.fail_on)?;
    let opts = ScanOptions {
        passive_only: cli.passive_only,
        level: level_from_str(&cli.level)?,
        spider: !cli.no_spider,
        allow_private: cli.allow_private,
        browser: cli.browser,
        graphql_mode: GraphqlMode::parse(&cli.graphql_mode).map_err(|e| anyhow::anyhow!(e))?,
        graphql_endpoint: cli.graphql_endpoint,
        ws_urls: cli.ws_url,
        grpc_reflection: cli.grpc_reflection,
        grpc_endpoint: cli.grpc_endpoint,
        ..ScanOptions::default()
    };
    let report = scan_url(&cli.url, &opts).await?;
    emit_and_persist(&report, fmt)?;
    exit_for_report(&report, fail);
}
