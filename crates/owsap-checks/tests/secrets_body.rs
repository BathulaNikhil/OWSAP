//! body_secrets check kind: leaked material in a fetched body flags
//! with redacted evidence (no secret bytes in the serialized report).

use owsap_checks::{run_checks_on_url, RunOptions};
use owsap_test_support::MockServer;

const LEAKED_KEY: &str = "AKIAZZZEXAMPLEZZZZZZ";

#[tokio::test]
async fn body_secret_is_flagged_and_redacted() {
    // MockServer serves a fixed body on / — reuse spawn of a router with
    // the leaked key in the body.
    let app = axum::Router::new().route(
        "/",
        axum::routing::get(|| async {
            format!("<html><body>debug key: {LEAKED_KEY}</body></html>")
        }),
    );
    let server = MockServer::spawn(app).await;
    let url = format!("{}/", server.base_url());
    let findings = run_checks_on_url(
        &url,
        &RunOptions {
            allow_private: true,
            passive_only: true,
            include_active: false,
            ..RunOptions::default()
        },
    )
    .await
    .expect("run");
    let hit = findings
        .iter()
        .find(|f| f.check_id.as_deref() == Some("CHK-SECRET-EXPOSED"))
        .expect("secret finding expected");
    assert_eq!(
        hit.severity,
        owsap_core::Severity::High,
        "aws key is high severity"
    );
    let json = serde_json::to_string(&findings).expect("serialize");
    assert!(
        !json.contains(LEAKED_KEY),
        "report must never contain the secret bytes"
    );
    assert!(
        json.contains("aws_access_key"),
        "redacted pattern id present"
    );
}

#[tokio::test]
async fn clean_body_is_silent() {
    let server = MockServer::spawn_secure_headers().await;
    let url = format!("{}/", server.base_url());
    let findings = run_checks_on_url(
        &url,
        &RunOptions {
            allow_private: true,
            passive_only: true,
            include_active: false,
            ..RunOptions::default()
        },
    )
    .await
    .expect("run");
    assert!(
        !findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-SECRET-EXPOSED")),
        "clean body must not flag"
    );
}
