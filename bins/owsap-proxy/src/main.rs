use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use owsap_cli_util::init_tracing;
use owsap_proxy_lib::mitm::{self, ca_dir, ca_fingerprint, generate_ca, load_ca, save_ca};
use owsap_proxy_lib::{list_flows, serve_proxy};
use rustls::pki_types::CertificateDer;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "owsap-proxy", about = "OWSAP HTTP forward proxy", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the proxy.
    Serve {
        #[arg(long, default_value_t = 8088)]
        port: u16,
        /// Terminate HTTPS with the local CA (requires `ca init` first).
        #[arg(long)]
        mitm: bool,
        /// Extra upstream root CA (DER or PEM file) for verifying origins,
        /// appended to the web roots. Falls back to $OWSAP_UPSTREAM_CA.
        #[arg(long)]
        upstream_ca: Option<PathBuf>,
    },
    /// List recorded flows.
    Flows,
    /// Local CA management for HTTPS MITM.
    #[command(subcommand)]
    Ca(CaCmd),
}

#[derive(Subcommand)]
enum CaCmd {
    /// Generate a new local CA under `.owsap/ca/`.
    Init,
    /// Show CA fingerprint.
    Show,
}

#[tokio::main]
async fn main() {
    init_tracing("owsap_proxy=info,owsap_proxy_lib=info");
    if let Err(e) = run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            port,
            mitm,
            upstream_ca,
        } => {
            if !mitm {
                println!(
                    "HTTP forward proxy on 127.0.0.1:{port} (CONNECT/TLS MITM disabled by default)"
                );
                serve_proxy(port).await?;
            } else {
                let dir = ca_dir();
                let ca = load_ca(&dir).with_context(|| {
                    format!(
                        "no local CA in {} — run `owsap-proxy ca init` first",
                        dir.display()
                    )
                })?;
                // Collect extra upstream roots (--upstream-ca or env).
                let mut extra = Vec::new();
                let extra_path = upstream_ca
                    .or_else(|| std::env::var_os("OWSAP_UPSTREAM_CA").map(PathBuf::from));
                if let Some(path) = extra_path {
                    let bytes = std::fs::read(&path)
                        .with_context(|| format!("reading upstream CA {}", path.display()))?;
                    extra = parse_certs(&bytes);
                    // codeql[rust/cleartext-logging] -- count + path only; no cert material logged.
                    println!(
                        "upstream extra roots: {} from {}",
                        extra.len(),
                        path.display()
                    );
                }
                let mitm = mitm::Mitm::new(&ca, &extra)?;
                println!(
                    "MITM proxy on 127.0.0.1:{port} (CA fingerprint {})",
                    ca_fingerprint(&ca.cert_der)
                );
                println!(
                    "Clients must trust the CA cert at {}",
                    dir.join("ca.pem").display()
                );
                mitm::serve_proxy_mitm(port, mitm).await?;
            }
        }
        Commands::Flows => {
            for id in list_flows()? {
                println!("{id}");
            }
        }
        Commands::Ca(cmd) => match cmd {
            CaCmd::Init => {
                let bundle = generate_ca()?;
                let dir = ca_dir();
                save_ca(&dir, &bundle)?;
                println!("CA created: {}", dir.join("ca.pem").display());
                println!("Key kept private at: {}", dir.join("ca-key.pem").display());
                println!(
                    "Fingerprint (SHA-256): {}",
                    ca_fingerprint(&bundle.cert_der)
                );
                print_trust_instructions(&dir);
            }
            CaCmd::Show => {
                let dir = ca_dir();
                let ca = load_ca(&dir).with_context(|| {
                    format!(
                        "no local CA in {} — run `owsap-proxy ca init` first",
                        dir.display()
                    )
                })?;
                println!("CA cert: {}", dir.join("ca.pem").display());
                println!("Fingerprint (SHA-256): {}", ca_fingerprint(&ca.cert_der));
            }
        },
    }
    Ok(())
}

fn parse_certs(bytes: &[u8]) -> Vec<CertificateDer<'static>> {
    // PEM first, then DER.
    let pem: Vec<_> = pem::parse_many(bytes)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| CertificateDer::from(p.contents().to_vec()))
        .collect();
    if !pem.is_empty() {
        return pem;
    }
    vec![CertificateDer::from(bytes.to_vec())]
}

fn print_trust_instructions(dir: &std::path::Path) {
    println!(
        "\nTo make clients trust the CA (intercepted HTTPS):\n  \
         Windows: certutil -addstore Root {}\n  \
         macOS:   security add-trusted-cert -r trustRoot -k {} \
         (or add the cert to a keychain)\n  \
         Linux:   copy {} to /usr/local/share/ca-certificates/owsap-ca.crt \
         and run update-ca-certificates\n\n\
         Scanner side: pass the CA to reqwest via OWSAP_CA={} (if your build enables native certs)\n\
         Upstream verification still uses web roots by default; \
         --upstream-ca (or $OWSAP_UPSTREAM_CA) adds extra origin roots.",
        dir.join("ca.pem").display(),
        dir.join("ca.pem").display(),
        dir.join("ca.pem").display(),
        dir.join("ca.pem").display(),
    );
}
