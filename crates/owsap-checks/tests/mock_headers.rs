use owsap_catalog::CheckLevel;
use owsap_checks::{run_checks_on_url, RunOptions};
use owsap_test_support::MockServer;

async fn findings_for_body_and_headers(
    body: &'static str,
    headers: Vec<(&'static str, &'static str)>,
) -> Vec<owsap_core::Finding> {
    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    use axum::response::Html;
    use axum::routing::get;
    use axum::Router;

    let app = Router::new().route(
        "/",
        get(move || {
            let headers = headers.clone();
            let body = body;
            async move {
                let mut map = HeaderMap::new();
                for (k, v) in headers {
                    map.insert(
                        k.parse::<HeaderName>().expect("header"),
                        v.parse::<HeaderValue>().expect("value"),
                    );
                }
                (map, Html(body))
            }
        }),
    );
    let server = MockServer::spawn(app).await;
    let url = format!("{}/", server.base_url());
    run_checks_on_url(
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
    .expect("run")
}

#[tokio::test]
async fn secure_root_has_csp() {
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
            .any(|f| f.check_id.as_deref() == Some("CHK-HDR-CSP")),
        "CSP should be present on mock secure root"
    );
}

async fn findings_with_cookie(set_cookie: &'static str) -> Vec<owsap_core::Finding> {
    let server = MockServer::spawn_set_cookie(set_cookie).await;
    let url = format!("{}/", server.base_url());
    run_checks_on_url(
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
    .expect("run")
}

#[tokio::test]
async fn header_regex_flags_wildcard_cors() {
    let findings = findings_for_body_and_headers(
        "<html><body>ok</body></html>",
        vec![("access-control-allow-origin", "*")],
    )
    .await;
    assert!(
        findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-API-CORS-REGEX")),
        "wildcard CORS should be flagged by regex kind"
    );
}

#[tokio::test]
async fn js_surface_flags_eval() {
    let findings = findings_for_body_and_headers("<script>eval('x')</script>", Vec::new()).await;
    assert!(
        findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-JS-EVAL")),
        "eval sink should be flagged by js_surface kind"
    );
}

#[tokio::test]
async fn storage_inspect_flags_local_storage() {
    let findings =
        findings_for_body_and_headers("<script>localStorage.getItem('token')</script>", Vec::new())
            .await;
    assert!(
        findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-STORAGE-LOCAL")),
        "localStorage should be flagged by storage_inspect kind"
    );
}

#[tokio::test]
async fn host_prefix_cookie_rules() {
    // __Host- cookie without Secure violates the prefix contract.
    let bad = findings_with_cookie("__Host-token=abc; HttpOnly; Path=/").await;
    assert!(
        bad.iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-COOKIE-HOST-PREFIX")),
        "insecure __Host- cookie should be flagged"
    );

    // Fully compliant __Host- cookie stays silent for this check.
    let good = findings_with_cookie("__Host-token=abc; Secure; HttpOnly; Path=/").await;
    assert!(
        !good
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-COOKIE-HOST-PREFIX")),
        "compliant __Host- cookie should not be flagged"
    );
}

#[tokio::test]
async fn secure_prefix_cookie_rules() {
    // __Secure- cookie without Secure violates the prefix contract.
    let bad = findings_with_cookie("__Secure-token=abc; HttpOnly").await;
    assert!(
        bad.iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-COOKIE-SECURE-PREFIX")),
        "__Secure- cookie without Secure should be flagged"
    );
}
