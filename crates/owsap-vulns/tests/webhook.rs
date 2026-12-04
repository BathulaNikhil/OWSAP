use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use owsap_core::{Finding, RunReport, Severity};
use owsap_test_support::MockServer;
use owsap_vulns::webhook::{notify, send, WebhookError, WebhookFormat};
use serde_json::Value;
use std::sync::{Arc, Mutex};

type Captured = Arc<Mutex<Vec<Value>>>;

async fn hook(State(c): State<Captured>, Json(v): Json<Value>) -> StatusCode {
    c.lock().unwrap().push(v);
    StatusCode::OK
}

async fn spawn_capture() -> (MockServer, Captured) {
    let captured: Captured = Arc::default();
    let app = Router::new()
        .route("/hook", post(hook))
        .route(
            "/fail",
            post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .route(
            "/redir",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "http://127.0.0.1:9/")],
                )
            }),
        )
        .with_state(captured.clone());
    (MockServer::spawn(app).await, captured)
}

fn report() -> RunReport {
    let mut f = Finding::new("CHK-X", "Title", Severity::High, "s");
    f.target = Some("https://x.test/".into());
    f.evidence = Some("secret-evidence".into());
    RunReport::new("scan", "https://x.test/", vec![f])
}

#[tokio::test]
async fn delivers_each_format() {
    let (srv, captured) = spawn_capture().await;
    let url = format!("http://{}/hook", srv.addr);
    for fmt in [
        WebhookFormat::Slack,
        WebhookFormat::Jira,
        WebhookFormat::Generic,
    ] {
        let status = notify(&url, fmt, &report(), true).await.unwrap();
        assert_eq!(status, 200);
    }
    let got = captured.lock().unwrap();
    assert_eq!(got.len(), 3);
    assert!(got[0]["text"].as_str().unwrap().contains("Title"));
    assert_eq!(got[1]["priority"], "High");
    assert_eq!(got[2]["total"], 1);
    assert!(!serde_json::to_string(&*got)
        .unwrap()
        .contains("secret-evidence"));
}

#[tokio::test]
async fn non_2xx_and_redirects_are_errors() {
    let (srv, _c) = spawn_capture().await;
    let fail = format!("http://{}/fail", srv.addr);
    assert!(matches!(
        send(&fail, &Value::Null, true).await,
        Err(WebhookError::Status(500))
    ));
    let redir = format!("http://{}/redir", srv.addr);
    assert!(matches!(
        send(&redir, &Value::Null, true).await,
        Err(WebhookError::Status(302))
    ));
}

#[tokio::test]
async fn private_targets_blocked_by_default() {
    let (srv, captured) = spawn_capture().await;
    let url = format!("http://{}/hook", srv.addr);
    let err = send(&url, &Value::Null, false).await.unwrap_err();
    assert!(matches!(err, WebhookError::Blocked(_)));
    assert!(captured.lock().unwrap().is_empty());
    assert!(matches!(
        send("not a url", &Value::Null, true).await,
        Err(WebhookError::BadUrl)
    ));
    assert!(matches!(
        send("ftp://example.com/x", &Value::Null, true).await,
        Err(WebhookError::Blocked(_))
    ));
}

#[tokio::test]
async fn errors_never_contain_the_webhook_secret() {
    // Nothing listens on port 1: the connect error must not echo the URL.
    let url = "http://127.0.0.1:1/services/T000/B000/SUPERSECRET";
    let err = send(url, &Value::Null, true).await.unwrap_err();
    assert!(!err.to_string().contains("SUPERSECRET"), "{err}");
}

#[test]
fn format_parsing() {
    assert_eq!(
        "Slack".parse::<WebhookFormat>().unwrap(),
        WebhookFormat::Slack
    );
    assert_eq!(
        "json".parse::<WebhookFormat>().unwrap(),
        WebhookFormat::Generic
    );
    assert!("teams".parse::<WebhookFormat>().is_err());
}
