use owsap_core::{Finding, RunReport, Severity};
use owsap_report::to_sarif;

fn sample() -> RunReport {
    let mut a = Finding::new(
        "CHK-HDR-CSP",
        "Content-Security-Policy missing",
        Severity::High,
        "CSP header is absent.",
    );
    a.target = Some("https://x.test/".into());
    a.cwe = Some("CWE-1021".into());
    a.cvss = Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N".into());
    a.top10 = vec!["A05".into()];

    let mut b = Finding::new("CHK-SECRET-EXPOSED", "Secret exposed", Severity::Low, "s");
    b.target = Some("config/app.toml:12".into());
    RunReport::new("scan", "https://x.test/", vec![a, b])
}

#[test]
fn sarif_is_upload_ready_for_github_code_scanning() {
    let sarif = to_sarif(&sample());
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );

    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "OWSAP");
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    // Rule metadata is only emitted when a finding carries CWE/CVSS/Top-10
    // properties; the second sample finding intentionally has none.
    assert_eq!(rules.len(), 1);

    let csp_rule = rules
        .iter()
        .find(|r| r["id"] == "CHK-HDR-CSP")
        .expect("CSP rule metadata");
    assert_eq!(csp_rule["properties"]["tags"][0], "CWE-1021");
    assert_eq!(csp_rule["properties"]["tags"][1], "security");
    assert_eq!(
        csp_rule["properties"]["cvss"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"
    );
    assert_eq!(csp_rule["properties"]["owsap:top10"][0], "A05");

    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["ruleId"], "CHK-HDR-CSP");
    assert_eq!(results[0]["level"], "error");
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "https://x.test/"
    );
    assert_eq!(results[1]["level"], "note");
    assert_eq!(
        results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "config/app.toml:12"
    );
}

#[test]
fn sarif_empty_report_has_no_results_or_rules() {
    let sarif = to_sarif(&RunReport::new("scan", "t", vec![]));
    let run = &sarif["runs"][0];
    assert!(run["results"].as_array().unwrap().is_empty());
    assert!(run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .is_empty());
}
