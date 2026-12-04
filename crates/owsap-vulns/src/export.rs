//! Report exports and webhook payload builders.
//!
//! File exports (`defectdojo_*`) are deterministic for a given report —
//! re-importing the same run is idempotent because every JSON finding
//! carries `unique_id_from_tool` = the stable [`crate::fingerprint`].
//! Webhook payloads (`slack_payload`, `jira_payload`, `generic_payload`)
//! deliberately omit finding evidence: they leave the machine, so they
//! only carry titles, severities, check ids and targets.

use crate::{fingerprint, normalize_target};
use owsap_core::{Finding, RunReport, Severity};
use serde_json::{json, Value};

/// DefectDojo spells severities with a leading capital.
fn dojo_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

/// `CWE-79` → `79`.
fn cwe_number(cwe: Option<&str>) -> Option<u32> {
    cwe?.strip_prefix("CWE-")?.parse().ok()
}

fn description(f: &Finding) -> String {
    let mut d = f.summary.clone();
    if let Some(ev) = &f.evidence {
        d.push_str("\n\nEvidence: ");
        d.push_str(ev);
    }
    if let Some(t) = &f.target {
        d.push_str("\n\nTarget: ");
        d.push_str(&normalize_target(t));
    }
    d
}

fn is_http_url(target: &str) -> bool {
    url::Url::parse(target)
        .map(|u| matches!(u.scheme(), "http" | "https"))
        .unwrap_or(false)
}

/// DefectDojo "Generic Findings Import" JSON.
pub fn defectdojo_json(report: &RunReport) -> Value {
    let date = report.meta.started_at.date().to_string();
    let findings: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let target = f.target.clone().unwrap_or_default();
            let mut item = json!({
                "title": f.title,
                "description": description(f),
                "severity": dojo_severity(f.severity),
                "mitigation": f.fix_hint.clone().unwrap_or_default(),
                "date": date,
                "active": true,
                "verified": false,
                "false_p": false,
                // No `duplicate`: the Generic Findings Import parser rejects
                // unknown fields. Dedupe is via `unique_id_from_tool`.
                "unique_id_from_tool": fingerprint(f),
                "vuln_id_from_tool": f.check_id.clone().unwrap_or_default(),
                "tags": f.top10.iter().chain(f.attack.iter()).cloned().collect::<Vec<_>>(),
            });
            let obj = item.as_object_mut().expect("object");
            if let Some(n) = cwe_number(f.cwe.as_deref()) {
                obj.insert("cwe".into(), json!(n));
            }
            if is_http_url(&target) {
                obj.insert("endpoints".into(), json!([normalize_target(&target)]));
            } else if !target.is_empty() {
                // `path:line` targets (secrets/SAST) map to file_path/line.
                match target.rsplit_once(':') {
                    Some((path, line)) if line.parse::<u32>().is_ok() => {
                        obj.insert("file_path".into(), json!(path));
                        obj.insert("line".into(), json!(line.parse::<u32>().unwrap_or(0)));
                    }
                    _ => {
                        obj.insert("file_path".into(), json!(target));
                    }
                }
            }
            item
        })
        .collect();
    json!({ "findings": findings })
}

fn csv_cell(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\"").replace('\r', ""))
}

/// DefectDojo generic CSV (header + one row per finding).
pub fn defectdojo_csv(report: &RunReport) -> String {
    let date = report.meta.started_at.date().to_string();
    let mut out = String::from(
        "Date,Title,CweId,Url,Severity,Description,Mitigation,Impact,References,Active,Verified,FalsePositive,Duplicate\n",
    );
    for f in &report.findings {
        let target = f.target.clone().unwrap_or_default();
        let url = if is_http_url(&target) {
            normalize_target(&target)
        } else {
            String::new()
        };
        let cwe = cwe_number(f.cwe.as_deref())
            .map(|n| n.to_string())
            .unwrap_or_default();
        let cells = [
            date.clone(),
            csv_cell(&f.title),
            cwe,
            csv_cell(&url),
            dojo_severity(f.severity).to_string(),
            csv_cell(&description(f)),
            csv_cell(f.fix_hint.as_deref().unwrap_or("")),
            csv_cell(""),
            csv_cell(&fingerprint(f)),
            "true".into(),
            "false".into(),
            "false".into(),
            "false".into(),
        ];
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

fn severity_counts(report: &RunReport) -> [usize; 5] {
    let mut c = [0usize; 5];
    for f in &report.findings {
        let idx = match f.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info => 4,
        };
        c[idx] += 1;
    }
    c
}

fn summary_line(report: &RunReport) -> String {
    let c = severity_counts(report);
    format!(
        "OWSAP {} of {}: {} finding(s) — {} critical, {} high, {} medium, {} low, {} info",
        report.meta.tool,
        normalize_target(&report.meta.target),
        report.findings.len(),
        c[0],
        c[1],
        c[2],
        c[3],
        c[4]
    )
}

/// Findings sorted worst-first (stable within a severity).
fn top_findings(report: &RunReport, n: usize) -> Vec<&Finding> {
    let mut v: Vec<&Finding> = report.findings.iter().collect();
    v.sort_by_key(|f| std::cmp::Reverse(f.severity));
    v.truncate(n);
    v
}

/// Markdown body for a GitHub pull-request comment (`gh pr comment -F -`).
/// Inline code-scanning annotations come from uploading the SARIF report
/// (see docs); this comment is the human-readable roll-up.
pub fn github_comment(report: &RunReport) -> String {
    let mut out = String::new();
    out.push_str("### OWSAP security scan\n\n");
    out.push_str(&summary_line(report));
    out.push_str("\n\n");
    if report.findings.is_empty() {
        out.push_str("No findings.\n");
        return out;
    }
    out.push_str("| Severity | Check | Title | Target |\n|---|---|---|---|\n");
    for f in top_findings(report, 20) {
        out.push_str(&format!(
            "| {} | `{}` | {} | {} |\n",
            f.severity,
            f.check_id.as_deref().unwrap_or("-"),
            md_cell(&f.title),
            md_cell(&normalize_target(f.target.as_deref().unwrap_or("-"))),
        ));
    }
    if report.findings.len() > 20 {
        out.push_str(&format!(
            "\n_…and {} more (see the attached SARIF report)._\n",
            report.findings.len() - 20
        ));
    }
    out
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Escape Slack mrkdwn control characters.
fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Slack incoming-webhook payload.
pub fn slack_payload(report: &RunReport) -> Value {
    let mut lines = vec![format!("*{}*", slack_escape(&summary_line(report)))];
    for f in top_findings(report, 10) {
        lines.push(format!(
            "• [{}] {} (`{}`)",
            f.severity,
            slack_escape(&f.title),
            slack_escape(f.check_id.as_deref().unwrap_or("-"))
        ));
    }
    json!({ "text": lines.join("\n") })
}

/// Jira Automation incoming-webhook payload (flat fields) plus a
/// REST-style `fields` object for custom rules.
pub fn jira_payload(report: &RunReport) -> Value {
    let worst = report
        .findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);
    let priority = match worst {
        Severity::Critical => "Highest",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Lowest",
    };
    let summary = summary_line(report);
    let body = top_findings(report, 20)
        .iter()
        .map(|f| {
            format!(
                "* [{}] {} ({})",
                f.severity,
                f.title,
                f.check_id.as_deref().unwrap_or("-")
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    json!({
        "summary": summary,
        "description": body,
        "priority": priority,
        "labels": ["owsap", "security"],
        "fields": {
            "summary": summary,
            "description": body,
            "issuetype": { "name": "Task" },
            "labels": ["owsap", "security"],
        }
    })
}

/// Tool-neutral JSON summary (no evidence).
pub fn generic_payload(report: &RunReport) -> Value {
    let c = severity_counts(report);
    json!({
        "tool": "owsap",
        "run_id": report.meta.id,
        "scan_tool": report.meta.tool,
        "target": normalize_target(&report.meta.target),
        "total": report.findings.len(),
        "counts": {
            "critical": c[0], "high": c[1], "medium": c[2], "low": c[3], "info": c[4]
        },
        "findings": top_findings(report, 50).iter().map(|f| json!({
            "fingerprint": fingerprint(f),
            "check_id": f.check_id,
            "title": f.title,
            "severity": f.severity.to_string(),
            "target": f.target.as_deref().map(normalize_target),
            "cwe": f.cwe,
        })).collect::<Vec<_>>(),
    })
}
