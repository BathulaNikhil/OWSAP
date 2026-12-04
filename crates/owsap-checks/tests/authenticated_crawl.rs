use owsap_catalog::CheckLevel;
use owsap_checks::{run_checks_on_url, RunOptions};
use owsap_http::{perform_form_login, ClientConfig, FormLoginConfig};
use owsap_test_support::MockServer;

#[tokio::test]
async fn form_login_then_authenticated_crawl() {
    // codeql[rust/hard-coded-cryptographic-value] -- mock-server fixture, test only.
    let server = MockServer::spawn_form_login("worker", "s3cret-pw").await;
    let base = server.base_url();
    let cfg = ClientConfig {
        allow_private: true,
        ..ClientConfig::default()
    };
    let login = FormLoginConfig::new(format!("{base}/login"));

    // Happy path: login succeeds, session cookie captured, redirect seed known.
    // codeql[rust/hard-coded-cryptographic-value] -- mock-server fixture, test only.
    let result = perform_form_login(&cfg, &login, "worker", "s3cret-pw")
        .await
        .expect("login");
    assert!(
        result
            .auth
            .cookie
            .as_deref()
            .is_some_and(|c| c.contains("session=mock-session-token")),
        "session cookie should be captured, got {:?}",
        result.auth.cookie
    );
    assert_eq!(
        result.post_login_url.as_deref(),
        Some(format!("{base}/protected").as_str())
    );

    // Redaction: the password must never leak into debug/error output.
    assert!(
        !format!("{result:?}").contains("s3cret-pw"),
        "login result must not contain the password"
    );
    // codeql[rust/hard-coded-cryptographic-value] -- mock-server fixture, test only.
    let err = perform_form_login(&cfg, &login, "worker", "wrong")
        .await
        .expect_err("bad password must fail");
    assert!(
        !err.to_string().contains("wrong"),
        "error message must not contain credentials: {err}"
    );

    // Authenticated crawl: the protected page intentionally has no CSP,
    // so its presence as a finding proves the crawl carried the session.
    let url = format!("{base}/protected");
    let findings = run_checks_on_url(
        &url,
        &RunOptions {
            level: CheckLevel::L2,
            allow_private: true,
            passive_only: true,
            include_active: false,
            auth: result.auth.clone(),
            ..RunOptions::default()
        },
    )
    .await
    .expect("run");
    assert!(
        findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-HDR-CSP")),
        "CSP finding expected on protected page with session"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-BODY-PYTRACE")),
        "protected-page body marker should be reported with session"
    );

    // Without the session the same URL is gated (401 "login required"):
    // the protected body marker must not appear.
    let anon = run_checks_on_url(
        &url,
        &RunOptions {
            level: CheckLevel::L2,
            allow_private: true,
            passive_only: true,
            include_active: false,
            ..RunOptions::default()
        },
    )
    .await
    .expect("run");
    assert!(
        !anon
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-BODY-PYTRACE")),
        "anonymous request should not reach the protected page body"
    );
}
