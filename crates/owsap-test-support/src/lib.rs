//! Tiny loopback mock origin for integration tests.

use axum::routing::get;
use axum::{response::Html, Router};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub struct MockServer {
    pub addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
}

impl MockServer {
    pub async fn spawn_secure_headers() -> Self {
        let app = Router::new()
            .route(
                "/",
                get(|| async {
                    (
                        [
                            ("content-security-policy", "default-src 'self'"),
                            ("x-content-type-options", "nosniff"),
                            ("x-frame-options", "DENY"),
                            ("referrer-policy", "no-referrer"),
                            ("strict-transport-security", "max-age=31536000"),
                        ],
                        Html("<html><body>ok</body></html>"),
                    )
                }),
            )
            .route(
                "/missing",
                get(|| async { Html("<html>no headers</html>") }),
            );
        Self::spawn(app).await
    }

    pub async fn spawn_set_cookie(set_cookie: &'static str) -> Self {
        use axum::http::HeaderMap;
        let app = Router::new().route(
            "/",
            get(|| async {
                let mut headers = HeaderMap::new();
                headers.insert(
                    axum::http::header::SET_COOKIE,
                    set_cookie.parse().expect("valid set-cookie"),
                );
                (headers, Html("<html><body>ok</body></html>"))
            }),
        );
        Self::spawn(app).await
    }

    /// Login-gated mock: GET /login renders a CSRF-token form; POST /login
    /// with the expected credentials 302s to /protected with a session
    /// cookie (other credentials get 401); GET /protected returns a page
    /// without security headers only when the session cookie is present.
    pub async fn spawn_form_login(username: &'static str, password: &'static str) -> Self {
        use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
        use axum::response::{IntoResponse, Redirect};
        use std::collections::HashMap;

        let app = Router::new()
            .route(
                "/login",
                get(|| async {
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::SET_COOKIE,
                        HeaderValue::from_static("pre_session=seed; Path=/"),
                    );
                    (
                        headers,
                        Html(r#"<html><body><form method="post" action="/login"><input type="hidden" name="csrf_token" value="tok123"><input name="username"><input name="password" type="password"><button>Log in</button></form></body></html>"#),
                    )
                        .into_response()
                })
                .post(move |axum::Form(fields): axum::Form<HashMap<String, String>>| async move {
                    let ok = fields.get("username").is_some_and(|u| u == username)
                        && fields.get("password").is_some_and(|p| p == password)
                        && fields.get("csrf_token").is_some_and(|t| t == "tok123");
                    if !ok {
                        return (StatusCode::UNAUTHORIZED, Html("bad credentials"))
                            .into_response();
                    }
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::SET_COOKIE,
                        HeaderValue::from_static("session=mock-session-token; Path=/; HttpOnly"),
                    );
                    (StatusCode::FOUND, headers, Redirect::to("/protected")).into_response()
                }),
            )
            .route(
                "/protected",
                get(|headers: HeaderMap| async move {
                    let cookie = headers
                        .get(header::COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if cookie.contains("session=mock-session-token") {
                        // The traceback-ish text is a deliberate marker:
                        // its check finding proves the crawl reached this body.
                        (StatusCode::OK, Html("<html><body>protected area<br>Traceback (most recent call last)</body></html>"))
                            .into_response()
                    } else {
                        (StatusCode::UNAUTHORIZED, Html("login required")).into_response()
                    }
                }),
            );
        Self::spawn(app).await
    }

    /// Two-step form-login mock: the first step issues a `stage=one`
    /// cookie and redirects to a confirmation form that requires the
    /// second form's distinct credentials before creating a session.
    pub async fn spawn_multi_step_form_login(
        first_username: &'static str,
        first_password: &'static str,
        second_username: &'static str,
        second_password: &'static str,
    ) -> Self {
        use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
        use axum::response::{IntoResponse, Redirect};
        use std::collections::HashMap;

        let app = Router::new()
            .route(
                "/login",
                get(|| async {
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::SET_COOKIE,
                        HeaderValue::from_static("pre_session=seed; Path=/"),
                    );
                    (
                        headers,
                        Html(r#"<html><body><form method="post" action="/login"><input type="hidden" name="csrf_token" value="tok123"><input name="username"><input name="password" type="password"><button>Next</button></form></body></html>"#),
                    )
                        .into_response()
                })
                .post(move |axum::Form(fields): axum::Form<HashMap<String, String>>| async move {
                    let ok = fields.get("username").is_some_and(|u| u == first_username)
                        && fields.get("password").is_some_and(|p| p == first_password)
                        && fields.get("csrf_token").is_some_and(|t| t == "tok123");
                    if !ok {
                        return (StatusCode::UNAUTHORIZED, Html("bad first credentials"))
                            .into_response();
                    }
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::SET_COOKIE,
                        HeaderValue::from_static("stage=one; Path=/"),
                    );
                    (StatusCode::FOUND, headers, Redirect::to("/confirm")).into_response()
                }),
            )
            .route(
                "/confirm",
                get(|| async {
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::SET_COOKIE,
                        HeaderValue::from_static("confirm_seed=ready; Path=/"),
                    );
                    (
                        headers,
                        Html(r#"<html><body><form method="post" action="/confirm"><input type="hidden" name="csrf_token" value="tok456"><input name="confirm_user"><input name="confirm_pass" type="password"><button>Confirm</button></form></body></html>"#),
                    )
                        .into_response()
                })
                .post(move |headers: HeaderMap, axum::Form(fields): axum::Form<HashMap<String, String>>| async move {
                    let cookie = headers
                        .get(header::COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let ok = fields
                        .get("confirm_user")
                        .is_some_and(|u| u == second_username)
                        && fields
                            .get("confirm_pass")
                            .is_some_and(|p| p == second_password)
                        && fields
                            .get("csrf_token")
                            .is_some_and(|t| t == "tok456")
                        && cookie.contains("stage=one");
                    if !ok {
                        return (StatusCode::FORBIDDEN, Html("bad confirmation"))
                            .into_response();
                    }
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::SET_COOKIE,
                        HeaderValue::from_static("session=multi-step-session; Path=/; HttpOnly"),
                    );
                    (StatusCode::FOUND, headers, Redirect::to("/protected")).into_response()
                }),
            )
            .route(
                "/protected",
                get(|headers: HeaderMap| async move {
                    let cookie = headers
                        .get(header::COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if cookie.contains("session=multi-step-session") {
                        (StatusCode::OK, Html("<html><body>protected multi-step area</body></html>"))
                            .into_response()
                    } else {
                        (StatusCode::UNAUTHORIZED, Html("login required")).into_response()
                    }
                }),
            );
        Self::spawn(app).await
    }

    pub async fn spawn(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await
                .ok();
        });
        Self {
            addr,
            shutdown: Some(tx),
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// GraphQL mock: introspection (recursive Node type) + execution
    /// that optionally requires an Authorization header.
    pub async fn spawn_graphql(auth_required: bool) -> Self {
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::Json;
        use axum::routing::post;

        async fn graphql(
            State(auth_required): State<bool>,
            headers: HeaderMap,
            body: axum::Json<serde_json::Value>,
        ) -> (StatusCode, Json<serde_json::Value>) {
            let query = body
                .get("query")
                .and_then(|q| q.as_str())
                .unwrap_or("")
                .to_string();
            if query.contains("__schema") {
                return (StatusCode::OK, Json(introspection_schema()));
            }
            if auth_required && headers.get("authorization").is_none() {
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({"errors": [{"message": "unauthenticated"}]})),
                );
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({"data": {"executed": true}})),
            )
        }

        let app = Router::new()
            .route("/graphql", post(graphql))
            .with_state(auth_required);
        Self::spawn(app).await
    }
}

fn introspection_schema() -> serde_json::Value {
    let ty =
        |name: &str, kind: &str| serde_json::json!({"name": name, "kind": kind, "ofType": null});
    let obj = |name: &str| serde_json::json!({"name": null, "kind": "OBJECT", "ofType": ty(name, "OBJECT")});
    serde_json::json!({
        "data": {"__schema": {
            "queryType": {"fields": [{"name": "node"}]},
            "mutationType": {"fields": [{"name": "echo"}]},
            "subscriptionType": null,
            "types": [
                {"name": "Query", "kind": "OBJECT", "fields": [
                    {"name": "node", "args": [], "type": obj("Node"), "defaultValue": null}
                ]},
                {"name": "Mutation", "kind": "OBJECT", "fields": [
                    {"name": "echo", "args": [], "type": ty("String", "SCALAR"), "defaultValue": null}
                ]},
                {"name": "Node", "kind": "OBJECT", "fields": [
                    {"name": "id", "args": [], "type": ty("ID", "SCALAR"), "defaultValue": null},
                    {"name": "text", "args": [], "type": ty("String", "SCALAR"), "defaultValue": null},
                    {"name": "child", "args": [], "type": obj("Node"), "defaultValue": null}
                ]},
                {"name": "String", "kind": "SCALAR", "fields": null},
                {"name": "ID", "kind": "SCALAR", "fields": null}
            ]
        }}
    })
}

/// Mock WebSocket origin: configurable origin/auth/subprotocol policy,
/// echoes every text/binary frame.
#[derive(Clone, Default)]
pub struct WsOriginConfig {
    pub reject_foreign_origin: bool,
    /// Require this (header, value) on the handshake, else 401.
    pub require_auth: Option<(String, String)>,
    /// Reflect any requested subprotocol back in the handshake.
    pub echo_subprotocol: bool,
}

pub struct WsMock {
    pub addr: std::net::SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
}

impl WsMock {
    pub fn url(&self) -> String {
        format!("ws://{}", self.addr)
    }
}

impl Drop for WsMock {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

pub async fn spawn_ws_origin(cfg: WsOriginConfig) -> WsMock {
    use futures::{SinkExt, StreamExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let cfg = cfg.clone();
                    tokio::spawn(async move {
                        let ws = tokio_tungstenite::accept_hdr_async(stream, move |req: &http::Request<()>, mut res: http::Response<()>| {
                            let cfg = cfg.clone();
                            let origin = req
                                .headers()
                                .get("origin")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            if cfg.reject_foreign_origin && !origin.is_empty() {
                                *res.status_mut() = http::StatusCode::FORBIDDEN;
                                return Ok(res);
                            }
                            if let Some((k, v)) = &cfg.require_auth {
                                let presented = req
                                    .headers()
                                    .get(k.as_str())
                                    .and_then(|h| h.to_str().ok())
                                    .unwrap_or("");
                                if presented != v.as_str() {
                                    *res.status_mut() = http::StatusCode::UNAUTHORIZED;
                                    return Ok(res);
                                }
                            }
                            if cfg.echo_subprotocol {
                                if let Some(proto) = req
                                    .headers()
                                    .get("sec-websocket-protocol")
                                    .and_then(|h| h.to_str().ok())
                                {
                                    if let Ok(val) = proto.parse::<http::HeaderValue>() {
                                        res.headers_mut().insert("sec-websocket-protocol", val);
                                    }
                                }
                            }
                            Ok(res)
                        })
                        .await;
                        let Ok(mut ws) = ws else { return };
                        while let Some(msg) = ws.next().await {
                            if let Ok(m) = msg {
                                if m.is_text() || m.is_binary() {
                                    let _ = ws.send(m).await;
                                }
                            }
                        }
                    });
                }
            }
        }
    });
    WsMock {
        addr,
        shutdown: Some(tx),
    }
}

/// Mock gRPC server speaking the reflection service over h2.
pub struct GrpcMock {
    pub addr: std::net::SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
}

impl GrpcMock {
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for GrpcMock {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

pub async fn spawn_grpc_reflection(services: Vec<String>) -> GrpcMock {
    use bytes::Bytes;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        use http::HeaderMap;
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let services = services.clone();
                    tokio::spawn(async move {
                        let mut conn = match h2::server::Builder::new().handshake(stream).await {
                            Ok(c) => c,
                            Err(_) => return,
                        };
                        while let Some(stream) = conn.accept().await {
                            let Ok((req, mut respond)) = stream else { break };
                            // Read the framed request body.
                            let mut recv = req.into_body();
                            let mut raw: Vec<u8> = Vec::new();
                            while let Some(chunk) = recv.data().await {
                                match chunk {
                                    Ok(c) => raw.extend_from_slice(&c),
                                    Err(_) => break,
                                }
                            }
                            let payload = unframe_grpc(&raw);
                            let resp_proto = build_reflection_response(payload.as_deref(), &services);
                            let framed = frame_grpc(resp_proto);
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .expect("response");
                            let mut send = match respond.send_response(response, false) {
                                Ok(s) => s,
                                Err(_) => break,
                            };
                            let _ = send.send_data(Bytes::from(framed), false);
                            let mut trailers = HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().expect("header"));
                            let _ = send.send_trailers(trailers);
                        }
                    });
                }
            }
        }
    });
    GrpcMock {
        addr,
        shutdown: Some(tx),
    }
}

fn frame_grpc(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 5);
    out.push(0u8);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

fn unframe_grpc(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 5 || raw[0] != 0 {
        return None;
    }
    let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if raw.len() < 5 + len {
        return None;
    }
    Some(raw[5..5 + len].to_vec())
}

// ---- minimal reflection wire types for the mock (mirrors grpc.rs) ----

#[derive(Clone, PartialEq, prost::Message)]
struct MockReflectionRequest {
    #[prost(string, tag = "4")]
    file_containing_symbol: String,
    #[prost(string, tag = "7")]
    list_services: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct MockReflectionResponse {
    #[prost(message, optional, tag = "4")]
    file_descriptor_response: Option<MockFileDescriptorResponse>,
    #[prost(message, optional, tag = "7")]
    list_services_response: Option<MockListServiceResponse>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct MockListServiceResponse {
    #[prost(message, repeated, tag = "1")]
    service: Vec<MockServiceResponse>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct MockServiceResponse {
    #[prost(string, tag = "1")]
    name: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct MockFileDescriptorResponse {
    #[prost(message, repeated, tag = "1")]
    file_descriptor_proto: Vec<MockFileDescriptorProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct MockFileDescriptorProto {
    #[prost(message, repeated, tag = "6")]
    service: Vec<MockServiceDescriptorProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct MockServiceDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, repeated, tag = "2")]
    method: Vec<MockMethodDescriptorProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct MockMethodDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
}

fn build_reflection_response(payload: Option<&[u8]>, services: &[String]) -> Vec<u8> {
    use prost::Message;
    let req = payload
        .and_then(|p| MockReflectionRequest::decode(p).ok())
        .unwrap_or(MockReflectionRequest {
            file_containing_symbol: String::new(),
            list_services: String::new(),
        });
    let resp = if !req.file_containing_symbol.is_empty() {
        MockReflectionResponse {
            file_descriptor_response: Some(MockFileDescriptorResponse {
                file_descriptor_proto: vec![MockFileDescriptorProto {
                    service: vec![MockServiceDescriptorProto {
                        name: req.file_containing_symbol.clone(),
                        method: vec![
                            MockMethodDescriptorProto {
                                name: "Echo".into(),
                            },
                            MockMethodDescriptorProto {
                                name: "Health".into(),
                            },
                        ],
                    }],
                }],
            }),
            list_services_response: None,
        }
    } else {
        MockReflectionResponse {
            file_descriptor_response: None,
            list_services_response: Some(MockListServiceResponse {
                service: services
                    .iter()
                    .map(|s| MockServiceResponse { name: s.clone() })
                    .collect(),
            }),
        }
    };
    resp.encode_to_vec()
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}
