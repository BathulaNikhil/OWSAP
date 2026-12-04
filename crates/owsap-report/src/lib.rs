use owsap_core::{save_run, Finding, RunReport, RunStoreError, Severity};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Markdown,
    Sarif,
}

impl OutputFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "text" | "txt" => Some(Self::Text),
            "json" => Some(Self::Json),
            "markdown" | "md" => Some(Self::Markdown),
            "sarif" => Some(Self::Sarif),
            _ => None,
        }
    }
}

pub fn to_markdown(report: &RunReport) -> String {
    to_markdown_with_asvs(report, None)
}

/// ASVS coverage summary embedded in report markdown.
#[derive(Debug, Clone)]
pub struct AsvsSummary {
    pub level: String,
    pub total: usize,
    pub covered: usize,
    pub unmet: Vec<String>,
}

impl AsvsSummary {
    pub fn percent(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.covered as f64) * 100.0 / (self.total as f64)
        }
    }
}

/// Generic coverage section for any scored catalog (ASVS, SAMM, MASVS)
/// embedded in report markdown.
#[derive(Debug, Clone)]
pub struct CoverageSummary {
    /// Display name, e.g. "ASVS L2", "SAMM", "MASVS".
    pub name: String,
    /// Label for the unmet list, e.g. "ASVS requirements".
    pub unmet_label: String,
    pub total: usize,
    pub covered: usize,
    pub unmet: Vec<String>,
}

impl CoverageSummary {
    pub fn percent(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.covered as f64) * 100.0 / (self.total as f64)
        }
    }
}

pub fn to_markdown_with_asvs(report: &RunReport, asvs: Option<&AsvsSummary>) -> String {
    let sections: Vec<CoverageSummary> = asvs
        .map(|s| CoverageSummary {
            name: format!("ASVS {}", s.level),
            unmet_label: "ASVS requirements".into(),
            total: s.total,
            covered: s.covered,
            unmet: s.unmet.clone(),
        })
        .into_iter()
        .collect();
    to_markdown_with_scores(report, &sections)
}

/// Report markdown with zero or more coverage sections (ASVS/SAMM/MASVS).
pub fn to_markdown_with_scores(report: &RunReport, sections: &[CoverageSummary]) -> String {
    let mut out = String::new();
    out.push_str(&format!("# OWSAP Report — {}\n\n", report.meta.tool));
    out.push_str(&format!("- **Run ID:** `{}`\n", report.meta.id));
    out.push_str(&format!("- **Target:** {}\n", report.meta.target));
    out.push_str(&format!(
        "- **Started:** {}\n",
        report
            .meta
            .started_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    ));
    out.push_str(&format!("- **Findings:** {}\n\n", report.findings.len()));
    for s in sections {
        out.push_str(&format!(
            "- **{} coverage:** {}/{} ({:.1}%)\n\n",
            s.name,
            s.covered,
            s.total,
            s.percent()
        ));
        if !s.unmet.is_empty() {
            out.push_str(&format!("**Unmet {}:**\n\n", s.unmet_label));
            for u in &s.unmet {
                out.push_str(&format!("- `{u}`\n"));
            }
            out.push('\n');
        }
    }
    if report.findings.is_empty() {
        out.push_str("_No findings._\n");
        return out;
    }
    for f in &report.findings {
        out.push_str(&format!("## [{}] {}\n\n", f.severity, f.title));
        out.push_str(&format!("{}\n\n", f.summary));
        if let Some(ev) = &f.evidence {
            out.push_str(&format!("**Evidence:** {}\n\n", ev));
        }
        if let Some(fix) = &f.fix_hint {
            out.push_str(&format!("**Fix hint:** {}\n\n", fix));
        }
        if !f.top10.is_empty() {
            out.push_str(&format!("**Top 10:** {}\n\n", f.top10.join(", ")));
        }
        if let Some(c) = &f.confidence {
            out.push_str(&format!("**Confidence:** {}\n\n", c));
        }
        if let Some(cwe) = &f.cwe {
            out.push_str(&format!("**CWE:** {}\n\n", cwe));
        }
        if let Some(cvss) = &f.cvss {
            out.push_str(&format!("**CVSS:** {}\n\n", cvss));
        }
    }
    out
}

pub fn to_json(report: &RunReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

pub fn to_sarif(report: &RunReport) -> Value {
    use std::collections::BTreeMap;
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let rule_id = f.check_id.clone().unwrap_or_else(|| f.id.clone());
            let mut props = serde_json::Map::new();
            if let Some(cwe) = &f.cwe {
                props.insert(
                    "tags".into(),
                    json!([cwe, "security"]),
                );
            }
            if let Some(cvss) = &f.cvss {
                props.insert("cvss".into(), json!(cvss));
            }
            if !f.top10.is_empty() {
                props.insert("owsap:top10".into(), json!(f.top10));
            }
            if !props.is_empty() {
                rules.entry(rule_id.clone()).or_insert_with(|| {
                    json!({
                        "id": rule_id,
                        "properties": props,
                    })
                });
            }
            json!({
                "ruleId": rule_id,
                "level": sarif_level(f.severity),
                "message": { "text": format!("{} — {}", f.title, f.summary) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.target.clone().unwrap_or_else(|| report.meta.target.clone()) }
                    }
                }]
            })
        })
        .collect();
    let rules_json: Vec<Value> = rules.into_values().collect();
    json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": { "driver": { "name": "OWSAP", "informationUri": "https://github.com/owsap/owsap", "version": env!("CARGO_PKG_VERSION"), "rules": rules_json } },
            "results": results
        }]
    })
}

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// Minimal CycloneDX 1.5 SBOM from package name@version strings.
pub fn to_cyclonedx(components: &[(String, String, String)]) -> Value {
    let comps: Vec<Value> = components
        .iter()
        .map(|(eco, name, ver)| {
            json!({
                "type": "library",
                "name": name,
                "version": ver,
                "bom-ref": format!("{eco}:{name}@{ver}"),
                "properties": [{"name": "owsap:ecosystem", "value": eco}]
            })
        })
        .collect();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": { "tools": [{ "name": "OWSAP", "version": env!("CARGO_PKG_VERSION") }] },
        "components": comps
    })
}

pub fn print_report(report: &RunReport, format: OutputFormat) -> Result<(), serde_json::Error> {
    match format {
        OutputFormat::Text => {
            println!(
                "OWSAP {} — {} finding(s) — run {}",
                report.meta.tool,
                report.findings.len(),
                report.meta.id
            );
            println!("Target: {}", report.meta.target);
            println!();
            for f in &report.findings {
                println!("[{}] {} ({})", f.severity, f.title, f.id);
                println!("  {}", f.summary);
                if let Some(ev) = &f.evidence {
                    println!("  evidence: {ev}");
                }
                println!();
            }
            if report.findings.is_empty() {
                println!("No findings.");
            }
        }
        OutputFormat::Json => println!("{}", to_json(report)?),
        OutputFormat::Markdown => print!("{}", to_markdown(report)),
        OutputFormat::Sarif => println!("{}", serde_json::to_string_pretty(&to_sarif(report))?),
    }
    Ok(())
}

pub fn persist_run(report: &RunReport) -> Result<PathBuf, RunStoreError> {
    let dir = save_run(report)?;
    fs::write(dir.join("report.md"), to_markdown(report))?;
    if let Ok(sarif) = serde_json::to_string_pretty(&to_sarif(report)) {
        let _ = fs::write(dir.join("report.sarif"), sarif);
    }
    // Fold the run into the cross-run vulnerability store (dedupe, status,
    // trends). Best-effort: a store problem must never fail a scan.
    if let Err(e) = owsap_vulns::ingest_default(report) {
        tracing::warn!(error = %e, "vulnerability store update failed");
    }
    Ok(dir)
}

pub fn severity_from_str(s: &str) -> Option<Severity> {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        "info" => Some(Severity::Info),
        _ => None,
    }
}

pub fn filter_baseline(findings: Vec<Finding>, baseline_ids: &[&str]) -> Vec<Finding> {
    findings
        .into_iter()
        .filter(|f| {
            f.check_id
                .as_ref()
                .map(|id| !baseline_ids.contains(&id.as_str()))
                .unwrap_or(true)
        })
        .collect()
}
