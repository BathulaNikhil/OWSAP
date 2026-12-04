//! Fixture values are synthetic (no real credentials).

use owsap_secrets::{scan_hits, scan_text, Pattern};

fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(&path).expect("fixture readable")
}

#[test]
fn detects_all_known_formats() {
    let hits = scan_hits(&fixture("leaked.toml"));
    let patterns: Vec<Pattern> = hits.iter().map(|h| h.pattern).collect();
    for expected in [
        Pattern::AwsAccessKey,
        Pattern::GithubToken,
        Pattern::SlackToken,
        Pattern::Jwt,
        Pattern::PrivateKey,
        Pattern::GenericAssignment,
    ] {
        assert!(
            patterns.contains(&expected),
            "missing pattern {expected:?}; got {patterns:?}"
        );
    }
}

#[test]
fn clean_file_has_no_hits() {
    let hits = scan_hits(&fixture("clean.toml"));
    assert!(hits.is_empty(), "clean file must not flag, got {hits:?}");
}

#[test]
fn findings_never_contain_secret_bytes() {
    let text = fixture("leaked.toml");
    let findings = scan_text("leaked.toml", &text);
    assert!(!findings.is_empty());
    let json = serde_json::to_string(&findings).expect("serialize");
    // The fixture's literal secret values must not appear anywhere.
    for secret in [
        "AKIAZZZEXAMPLEZZZZZZ",
        "A1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVWXYZ12",
        "123456789012-abcdefghij",
        "hunter2-secret-value",
        "n7QvX2mK9pLw4zRt6yUjHd3sBe5aFgHc",
    ] {
        assert!(
            !json.contains(secret),
            // codeql[rust/cleartext-logging] -- synthetic fixture value, test-only failure message.
            "secret bytes leaked into report: {secret}"
        );
    }
    // Evidence carries correlation hashes + pattern ids instead.
    assert!(json.contains("sha256="));
    assert!(json.contains("aws_access_key"));
}

#[test]
fn hit_correlation_hash_is_stable() {
    let text = fixture("leaked.toml");
    let a = scan_hits(&text);
    let b = scan_hits(&text);
    assert_eq!(a, b, "scan must be deterministic");
    for h in &a {
        assert_eq!(h.sha.len(), 16, "sha16 hex digest");
    }
}
