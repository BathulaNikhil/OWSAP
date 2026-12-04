#[cfg(feature = "browser")]
use axum::response::Html;
#[cfg(feature = "browser")]
use axum::routing::get;
#[cfg(feature = "browser")]
use axum::Router;
use owsap_scan_lib::browser::browser_probe;

#[cfg(not(feature = "browser"))]
#[tokio::test]
async fn browser_probe_is_noop_without_feature() {
    let mut frontier = Vec::new();
    let findings = browser_probe("http://127.0.0.1/lab/dom-xss", &mut frontier, 25).await;
    assert!(findings.is_empty());
    assert!(frontier.is_empty());
}

#[cfg(feature = "browser")]
#[tokio::test]
async fn browser_probe_detects_dom_xss_lab_when_chromium_is_available() {
    let app = Router::new().route(
        "/lab/dom-xss",
        get(|| async {
            Html(
                r#"<h1>DOM XSS lab</h1><div id="preview"></div><script>
const params = new URLSearchParams(window.location.search);
const payload = params.get('q') || params.get('owsap_probe') || window.location.hash.slice(1) || '';
document.getElementById('preview').innerHTML = payload;
</script>"#,
            )
        }),
    );
    let server = owsap_test_support::MockServer::spawn(app).await;
    let mut frontier = Vec::new();
    let findings = browser_probe(
        &format!("{}/lab/dom-xss", server.base_url()),
        &mut frontier,
        25,
    )
    .await;

    if findings
        .iter()
        .any(|finding| finding.check_id.as_deref() == Some("CHK-BROWSER-UNAVAILABLE"))
    {
        // Chromium is not installed in this environment; feature-gated tests
        // must skip cleanly rather than fail the whole suite.
        return;
    }

    assert!(
        findings
            .iter()
            .any(|finding| finding.check_id.as_deref() == Some("CHK-BROWSER-DOM-XSS-REFLECTED")),
        "expected DOM XSS finding, got: {findings:?}"
    );
}
