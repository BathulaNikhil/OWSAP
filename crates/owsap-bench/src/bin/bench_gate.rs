//! CI budget gate: compares criterion results and storage sizes with
//! `budgets.json`. Exits non-zero on any violation or missing result.

use anyhow::{Context, Result};
use clap::Parser;
use owsap_bench::{evaluate, measure_storage, Budgets};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "bench-gate", about = "Enforce OWSAP benchmark/storage budgets")]
struct Cli {
    /// Criterion output directory.
    #[arg(long, default_value = "target/criterion")]
    criterion_dir: PathBuf,
    #[arg(long, default_value = "crates/owsap-bench/budgets.json")]
    budgets: PathBuf,
    /// Release binaries to size-check, as `name=path` (repeatable).
    #[arg(long = "binary", value_name = "NAME=PATH")]
    binaries: Vec<String>,
    /// Skip criterion results (storage/binary checks only).
    #[arg(long)]
    skip_benches: bool,
}

/// Mean point estimate (ns) for every bench under the criterion dir.
fn read_means(dir: &Path) -> Result<BTreeMap<String, f64>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(out);
    };
    for e in entries.flatten() {
        let est = e.path().join("new").join("estimates.json");
        if let Ok(text) = std::fs::read_to_string(&est) {
            let v: serde_json::Value =
                serde_json::from_str(&text).with_context(|| format!("parse {}", est.display()))?;
            if let Some(mean) = v["mean"]["point_estimate"].as_f64() {
                out.insert(e.file_name().to_string_lossy().into_owned(), mean);
            }
        }
    }
    Ok(out)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut budgets: Budgets = serde_json::from_str(
        &std::fs::read_to_string(&cli.budgets)
            .with_context(|| format!("read {}", cli.budgets.display()))?,
    )?;
    let means = if cli.skip_benches {
        budgets.benches_ns.clear();
        BTreeMap::new()
    } else {
        read_means(&cli.criterion_dir)?
    };
    let mut binaries = BTreeMap::new();
    for spec in &cli.binaries {
        let (name, path) = spec
            .split_once('=')
            .with_context(|| format!("--binary expects NAME=PATH, got '{spec}'"))?;
        let size = std::fs::metadata(path)
            .with_context(|| format!("stat {path}"))?
            .len();
        binaries.insert(name.to_string(), size);
    }
    let storage = measure_storage();

    for (k, v) in &means {
        println!("bench   {k:<32} {v:>12.0} ns");
    }
    for (k, v) in &storage {
        println!("storage {k:<32} {v:>12} bytes");
    }
    for (k, v) in &binaries {
        println!("binary  {k:<32} {v:>12} bytes");
    }

    let violations = evaluate(&budgets, &means, &storage, &binaries);
    if violations.is_empty() {
        println!("bench-gate: all budgets met");
        return Ok(());
    }
    for v in &violations {
        eprintln!("VIOLATION: {}", v.0);
    }
    std::process::exit(1);
}
