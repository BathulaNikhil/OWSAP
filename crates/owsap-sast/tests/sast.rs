//! SAST-lite fixture tests: every bad fixture must trigger its rule,
//! clean fixtures must stay silent, and everything is Low/advisory.

use owsap_core::Severity;
use owsap_sast::{rules, scan_text};

fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(&path).expect("fixture readable")
}

fn check_ids(findings: &[owsap_core::Finding]) -> Vec<&str> {
    findings
        .iter()
        .map(|f| f.check_id.as_deref().unwrap_or(""))
        .collect()
}

#[test]
fn rust_fixture_triggers_all_rust_rules() {
    let findings = scan_text("bad.rs", &fixture("bad.rs"));
    let ids = check_ids(&findings);
    assert!(ids.contains(&"SAST-UNSAFE"), "ids: {ids:?}");
    assert!(ids.contains(&"SAST-TRANSMUTE"), "ids: {ids:?}");
    assert!(ids.contains(&"SAST-SQL-FORMAT"), "ids: {ids:?}");
    for f in &findings {
        assert_eq!(f.severity, Severity::Low, "sast findings are advisory Low");
    }
}

#[test]
fn js_fixture_triggers_eval_and_sink_rules() {
    let findings = scan_text("bad.js", &fixture("bad.js"));
    let ids = check_ids(&findings);
    assert!(ids.contains(&"SAST-EVAL"), "ids: {ids:?}");
    assert!(ids.contains(&"SAST-INNERHTML"), "ids: {ids:?}");
}

#[test]
fn go_fixture_triggers_unsafe_and_sql_rules() {
    let findings = scan_text("bad.go", &fixture("bad.go"));
    let ids = check_ids(&findings);
    assert!(ids.contains(&"SAST-UNSAFE"), "ids: {ids:?}");
    assert!(ids.contains(&"SAST-SQL-FORMAT"), "ids: {ids:?}");
}

#[test]
fn clean_fixtures_are_silent() {
    assert!(scan_text("clean.rs", &fixture("clean.rs")).is_empty());
    assert!(scan_text("clean.js", &fixture("clean.js")).is_empty());
}

#[test]
fn rule_pack_covers_documented_ids() {
    let ids: Vec<&str> = rules().iter().map(|r| r.id).collect();
    for expected in [
        "SAST-UNSAFE",
        "SAST-TRANSMUTE",
        "SAST-SQL-FORMAT",
        "SAST-EVAL",
        "SAST-INNERHTML",
    ] {
        assert!(ids.contains(&expected), "missing rule {expected}");
    }
}
