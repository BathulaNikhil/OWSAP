//! Shared fixtures and budget logic for OWSAP benchmarks.
//!
//! Benchmarks (`cargo bench -p owsap-bench`) use criterion. CI then runs
//! `bench-gate`, which compares criterion's mean estimates and a few
//! storage sizes against absolute ceilings in `budgets.json`. Absolute
//! ceilings (set well above typical results) are used instead of
//! run-to-run comparison because shared CI runners are too noisy for
//! tight relative gates; they still catch order-of-magnitude regressions.

use owsap_core::{Finding, RunReport, Severity};
use serde::Deserialize;
use std::collections::BTreeMap;

/// Deterministic synthetic run with `n` findings.
pub fn synthetic_report(n: usize) -> RunReport {
    let severities = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];
    let findings = (0..n)
        .map(|i| {
            let mut f = Finding::new(
                format!("CHK-BENCH-{:04}", i % 40),
                format!("Synthetic finding {i}"),
                severities[i % severities.len()],
                "A representative summary sentence describing the issue and why it matters.",
            );
            f.target = Some(format!("https://bench.example/path/{i}?q={i}"));
            f.evidence = Some("header: value; observed behaviour of the target".into());
            f.fix_hint = Some("Apply the recommended hardening setting.".into());
            f.top10 = vec!["A05".into()];
            f.cwe = Some("CWE-693".into());
            f
        })
        .collect();
    RunReport::new("scan", "https://bench.example/", findings)
}

/// HTML page with `n` same-origin links (spider link-extraction input).
pub fn html_page(n: usize) -> String {
    let mut s = String::from("<html><body>");
    for i in 0..n {
        s.push_str(&format!(
            "<a href=\"/section/{i}/page?id={i}\">link {i}</a><p>filler text {i}</p>"
        ));
        if i % 7 == 0 {
            s.push_str("<a href=\"https://other.example/x\">off-origin</a>");
        }
    }
    s.push_str("</body></html>");
    s
}

/// `package-lock.json` (v2 `packages` shape) with `n` dependencies.
pub fn npm_lock(n: usize) -> String {
    let mut pkgs = String::from("{\"name\":\"app\",\"lockfileVersion\":2,\"packages\":{\"\":{}");
    for i in 0..n {
        pkgs.push_str(&format!(
            ",\"node_modules/dep-{i}\":{{\"version\":\"1.{}.{}\"}}",
            i % 50,
            i % 9
        ));
    }
    pkgs.push_str("}}");
    pkgs
}

/// `requirements.txt` with `n` pinned packages.
pub fn requirements_txt(n: usize) -> String {
    (0..n)
        .map(|i| format!("package-{i}=={}.{}.{}\n", i % 5, i % 20, i % 9))
        .collect()
}

/// `go.sum` with `n` modules.
pub fn go_sum(n: usize) -> String {
    (0..n)
        .map(|i| {
            format!(
                "example.com/mod{i} v1.{}.0 h1:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=\n\
                 example.com/mod{i} v1.{}.0/go.mod h1:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=\n",
                i % 30,
                i % 30
            )
        })
        .collect()
}

/// Source-like text with a handful of benign lines (secrets/SAST scan input).
pub fn source_text(lines: usize) -> String {
    (0..lines)
        .map(|i| format!("let value_{i} = compute({i}, \"label-{i}\"); // regular code\n"))
        .collect()
}

/// Ceilings enforced by `bench-gate`.
#[derive(Debug, Deserialize)]
pub struct Budgets {
    /// Criterion bench name -> max mean time in nanoseconds.
    pub benches_ns: BTreeMap<String, f64>,
    /// Measured artifact name -> max size in bytes.
    pub storage_bytes: BTreeMap<String, u64>,
    /// Release binary name -> max size in bytes (checked when provided).
    #[serde(default)]
    pub binary_bytes: BTreeMap<String, u64>,
}

/// One budget violation (or missing measurement).
#[derive(Debug, PartialEq)]
pub struct Violation(pub String);

/// Compare measurements to budgets. A budgeted bench with no measurement
/// is a violation so a silently-skipped benchmark cannot pass the gate.
pub fn evaluate(
    budgets: &Budgets,
    bench_mean_ns: &BTreeMap<String, f64>,
    storage: &BTreeMap<String, u64>,
    binaries: &BTreeMap<String, u64>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for (name, max) in &budgets.benches_ns {
        match bench_mean_ns.get(name) {
            None => out.push(Violation(format!("bench '{name}' produced no result"))),
            Some(v) if v > max => out.push(Violation(format!(
                "bench '{name}' mean {:.0} ns exceeds budget {:.0} ns",
                v, max
            ))),
            Some(_) => {}
        }
    }
    for (name, max) in &budgets.storage_bytes {
        match storage.get(name) {
            None => out.push(Violation(format!("storage '{name}' not measured"))),
            Some(v) if v > max => out.push(Violation(format!(
                "storage '{name}' is {v} bytes, budget {max}"
            ))),
            Some(_) => {}
        }
    }
    for (name, size) in binaries {
        if let Some(max) = budgets.binary_bytes.get(name) {
            if size > max {
                out.push(Violation(format!(
                    "binary '{name}' is {size} bytes, budget {max}"
                )));
            }
        }
    }
    out
}

/// Sizes of persisted artifacts for a 100-finding run.
pub fn measure_storage() -> BTreeMap<String, u64> {
    let report = synthetic_report(100);
    let mut store = owsap_vulns::VulnStore::default();
    store.ingest_report(&report);
    let mut m = BTreeMap::new();
    let len = |s: String| s.len() as u64;
    m.insert(
        "report_json_100".into(),
        len(serde_json::to_string_pretty(&report).unwrap_or_default()),
    );
    m.insert(
        "report_md_100".into(),
        len(owsap_report::to_markdown(&report)),
    );
    m.insert(
        "report_sarif_100".into(),
        len(serde_json::to_string_pretty(&owsap_report::to_sarif(&report)).unwrap_or_default()),
    );
    m.insert(
        "vuln_store_100".into(),
        len(serde_json::to_string_pretty(&store).unwrap_or_default()),
    );
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budgets() -> Budgets {
        Budgets {
            benches_ns: [("a".to_string(), 100.0)].into(),
            storage_bytes: [("s".to_string(), 10)].into(),
            binary_bytes: [("owsap".to_string(), 50)].into(),
        }
    }

    #[test]
    fn passes_within_budget() {
        let v = evaluate(
            &budgets(),
            &[("a".to_string(), 99.0)].into(),
            &[("s".to_string(), 10)].into(),
            &[("owsap".to_string(), 50)].into(),
        );
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn flags_overruns_and_missing_results() {
        let v = evaluate(
            &budgets(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[("owsap".to_string(), 51)].into(),
        );
        assert_eq!(v.len(), 3);
        let over = evaluate(
            &budgets(),
            &[("a".to_string(), 101.0)].into(),
            &[("s".to_string(), 11)].into(),
            &BTreeMap::new(),
        );
        assert_eq!(over.len(), 2);
    }

    #[test]
    fn fixtures_are_deterministic_and_sized() {
        assert_eq!(synthetic_report(10).findings.len(), 10);
        assert_eq!(html_page(5), html_page(5));
        assert!(npm_lock(3).contains("node_modules/dep-2"));
        assert_eq!(requirements_txt(4).lines().count(), 4);
        assert_eq!(go_sum(3).lines().count(), 6);
        assert!(measure_storage()["report_json_100"] > 0);
    }
}
