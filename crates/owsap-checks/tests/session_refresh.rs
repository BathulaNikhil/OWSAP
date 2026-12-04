use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use axum::Router;
use owsap_catalog::CheckLevel;
use owsap_checks::{run_checks_on_url, RunOptions, SessionRefresher};
use owsap_http::AuthProfile;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[tokio::test]
async fn gated_target_refreshes_session_once_and_retries() {
    let app = Router::new().route(
        "/target",
        get(|headers: HeaderMap| async move {
            let cookie = headers
                .get(header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if cookie.contains("session=refreshed-session") {
                (
                    StatusCode::OK,
                    Html("<html><body>Traceback (most recent call last)</body></html>"),
                )
                    .into_response()
            } else {
                (
                    StatusCode::UNAUTHORIZED,
                    Html("<html><body>login required</body></html>"),
                )
                    .into_response()
            }
        }),
    );
    let server = owsap_test_support::MockServer::spawn(app).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_refresher = Arc::clone(&calls);
    let refresher = SessionRefresher::new(move || {
        let calls = Arc::clone(&calls_for_refresher);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(AuthProfile {
                cookie: Some("session=refreshed-session".into()),
                ..AuthProfile::default()
            }))
        })
    });

    let opts = RunOptions {
        level: CheckLevel::L1,
        allow_private: true,
        passive_only: true,
        include_active: false,
        session_refresher: Some(refresher),
        ..RunOptions::default()
    };

    let findings = run_checks_on_url(&format!("{}/target", server.base_url()), &opts)
        .await
        .expect("checks");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-BODY-STACK")),
        "refreshed response should be checked: {:?}",
        findings
    );
}
