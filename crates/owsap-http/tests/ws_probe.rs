//! WebSocket probe integration tests against the mock WS origin.

use owsap_http::ws::probe_websocket;
use owsap_http::{AuthProfile, ClientConfig};
use owsap_test_support::{spawn_ws_origin, WsOriginConfig};

fn cfg() -> ClientConfig {
    ClientConfig {
        allow_private: true,
        ..ClientConfig::default()
    }
}

#[tokio::test]
async fn forged_origin_accepted_is_detected() {
    let server = spawn_ws_origin(WsOriginConfig::default()).await;
    let report = probe_websocket(&server.url(), &AuthProfile::default(), &cfg()).await;
    assert!(
        report.origin_forged_accepted,
        "mock accepts any origin; probe must flag CSWSH surface"
    );
}

#[tokio::test]
async fn origin_rejection_is_respected() {
    let server = spawn_ws_origin(WsOriginConfig {
        reject_foreign_origin: true,
        ..WsOriginConfig::default()
    })
    .await;
    let report = probe_websocket(&server.url(), &AuthProfile::default(), &cfg()).await;
    assert!(!report.origin_forged_accepted);
    assert!(report.unauthenticated_accepted);
}

#[tokio::test]
async fn auth_required_server_rejects_anon_but_echoes_authenticated() {
    let server = spawn_ws_origin(WsOriginConfig {
        require_auth: Some(("x-api-key".into(), "test-key".into())),
        ..WsOriginConfig::default()
    })
    .await;
    let anon = probe_websocket(&server.url(), &AuthProfile::default(), &cfg()).await;
    assert!(!anon.unauthenticated_accepted);

    let auth = AuthProfile {
        headers: vec![("x-api-key".into(), "test-key".into())],
        cookie: None,
        basic: None,
    };
    let authed = probe_websocket(&server.url(), &auth, &cfg()).await;
    assert!(authed.authenticated_accepted);
    assert!(authed.echo_ok, "authenticated echo must round-trip");
}

#[tokio::test]
async fn subprotocol_reflection_is_reported() {
    let server = spawn_ws_origin(WsOriginConfig {
        echo_subprotocol: true,
        ..WsOriginConfig::default()
    })
    .await;
    let report = probe_websocket(&server.url(), &AuthProfile::default(), &cfg()).await;
    assert_eq!(
        report.subprotocol_accepted.as_deref(),
        Some("owsap-probe"),
        "mock reflects the requested subprotocol"
    );
}

#[tokio::test]
async fn ssrf_blocks_metadata_host_by_default() {
    let cfg = ClientConfig::default(); // loopback blocked by default
    let report = probe_websocket("ws://169.254.169.254/ws", &AuthProfile::default(), &cfg).await;
    assert!(report.error.is_some());
    assert!(!report.live());
}
