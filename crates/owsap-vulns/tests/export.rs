use owsap_core::{Finding, RunReport, Severity};
use owsap_vulns::export::*;
use owsap_vulns::fingerprint;

fn sample() -> RunReport {
    let mut a = Finding::new(
        "CHK-HSTS",
        "Missing \"HSTS\", header",
        Severity::High,
        "No HSTS\nsecond line",
    );
    a.target = Some("https://x.test/a?token=1".into());
    a.cwe = Some("CWE-319".into());
    a.fix_hint = Some("Add the header".into());
    a.evidence = Some("evidence-bytes".into());
    a.top10 = vec!["A02".into()];

    let mut b = Finding::new("CHK-SECRET-EXPOSED", "Secret | pipe", Severity::Low, "s");
    b.target = Some("config/app.toml:12".into());

    let mut r = RunReport::new("scan", "https://x.test/", vec![a, b]);
    r.meta.id = "fixed-id".into();
    r
}

#[test]
fn csv_header_escaping_and_determinism() {
    let r = sample();
    let csv = defectdojo_csv(&r);
    let again = defectdojo_csv(&r);
    assert_eq!(csv, again, "export must be deterministic");
    assert!(csv.starts_with(
        "Date,Title,CweId,Url,Severity,Description,Mitigation,Impact,References,Active,Verified,FalsePositive,Duplicate\n"
    ));
    // Quotes doubled, commas/newlines preserved inside quoted cells.
    assert!(csv.contains("\"Missing \"\"HSTS\"\", header\""));
    assert!(csv.contains("No HSTS\nsecond line"));
    assert!(csv.contains(",319,"));
    // Query stripped from the URL column.
    assert!(csv.contains("\"https://x.test/a\""));
    assert!(!csv.contains("token=1\""));
    assert!(csv.contains(",High,"));
    assert!(csv.contains(",Low,"));
}

#[test]
fn defectdojo_json_is_idempotent_by_unique_id() {
    let r = sample();
    let j = defectdojo_json(&r);
    assert_eq!(j, defectdojo_json(&r));
    let items = j["findings"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0]["unique_id_from_tool"].as_str().unwrap(),
        fingerprint(&r.findings[0])
    );
    assert_eq!(items[0]["cwe"], 319);
    assert_eq!(items[0]["severity"], "High");
    assert_eq!(items[0]["endpoints"][0], "https://x.test/a");
    assert_eq!(items[0]["mitigation"], "Add the header");
    assert_eq!(items[1]["file_path"], "config/app.toml");
    assert_eq!(items[1]["line"], 12);
    assert!(items[1].get("endpoints").is_none());
    assert!(items[1].get("cwe").is_none());
    // The Generic Findings Import parser rejects unknown fields, so the
    // export must only carry parser-allowlisted keys.
    for item in items {
        assert!(
            item.get("duplicate").is_none(),
            "duplicate must not be exported"
        );
    }
}

#[test]
fn github_comment_table_and_escaping() {
    let md = github_comment(&sample());
    assert!(md.contains("### OWSAP security scan"));
    assert!(md.contains("| high | `CHK-HSTS` |"));
    assert!(md.contains("Secret \\| pipe"));
    let empty = RunReport::new("scan", "t", vec![]);
    assert!(github_comment(&empty).contains("No findings."));
}

#[test]
fn github_comment_truncates_long_lists() {
    let fs = (0..25)
        .map(|i| Finding::new("CHK-X", format!("t{i}"), Severity::Info, "s"))
        .collect();
    let md = github_comment(&RunReport::new("scan", "t", fs));
    assert!(md.contains("…and 5 more"));
}

#[test]
fn webhook_payloads_never_carry_evidence() {
    let r = sample();
    for p in [slack_payload(&r), jira_payload(&r), generic_payload(&r)] {
        assert!(
            !p.to_string().contains("evidence-bytes"),
            "evidence leaked: {p}"
        );
        assert!(!p.to_string().contains("token=1"), "query leaked: {p}");
    }
}

#[test]
fn slack_escapes_control_chars_and_jira_priority() {
    let mut f = Finding::new("CHK-X", "<!channel> & co", Severity::Critical, "s");
    f.target = Some("t".into());
    let r = RunReport::new("scan", "t", vec![f]);
    let s = slack_payload(&r)["text"].as_str().unwrap().to_string();
    assert!(s.contains("&lt;!channel&gt; &amp; co"));
    assert!(!s.contains("<!channel>"));
    assert_eq!(jira_payload(&r)["priority"], "Highest");
    assert_eq!(generic_payload(&r)["counts"]["critical"], 1);
}
