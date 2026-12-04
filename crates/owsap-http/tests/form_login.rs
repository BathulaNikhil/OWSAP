use owsap_http::{
    perform_form_login, ClientConfig, FormLoginConfig, FormLoginStepConfig, HttpClient,
};

#[tokio::test]
async fn form_login_captures_session_cookie_and_landing_url() {
    // codeql[rust/hard-coded-cryptographic-value] -- mock-server fixture, test only.
    let server = owsap_test_support::MockServer::spawn_form_login("alice", "correct-horse").await;
    let cfg = ClientConfig {
        allow_private: true,
        ..ClientConfig::default()
    };
    let login = FormLoginConfig {
        login_url: format!("{}/login", server.base_url()),
        username_field: "username".into(),
        password_field: "password".into(),
        steps: Vec::new(),
    };
    // codeql[rust/hard-coded-cryptographic-value] -- mock-server fixture, test only.
    let result = perform_form_login(&cfg, &login, "alice", "correct-horse")
        .await
        .expect("login");
    assert_eq!(
        result.post_login_url.as_deref(),
        Some(format!("{}/protected", server.base_url()).as_str())
    );
    let cookie = result.auth.cookie.expect("session cookie");
    assert!(cookie.contains("session=mock-session-token"));

    let resp = HttpClient::with_config(ClientConfig {
        allow_private: true,
        ..ClientConfig::default()
    })
    .unwrap()
    .get(&format!("{}/protected", server.base_url()))
    .await
    .unwrap();
    assert_eq!(resp.status, 401);
}

#[tokio::test]
async fn multi_step_login_merges_stage_cookies() {
    let server = owsap_test_support::MockServer::spawn_multi_step_form_login(
        "alice",
        "correct-horse",
        "ops",
        "second-secret",
    )
    .await;
    let cfg = ClientConfig {
        allow_private: true,
        ..ClientConfig::default()
    };
    let login = FormLoginConfig {
        login_url: format!("{}/login", server.base_url()),
        username_field: "username".into(),
        password_field: "password".into(),
        steps: vec![FormLoginStepConfig {
            login_url: format!("{}/confirm", server.base_url()),
            username_field: "confirm_user".into(),
            password_field: "confirm_pass".into(),
            username: Some("ops".into()),
            password: Some("second-secret".into()),
        }],
    };
    // codeql[rust/hard-coded-cryptographic-value] -- mock-server fixture, test only.
    let result = perform_form_login(&cfg, &login, "alice", "correct-horse")
        .await
        .expect("multi-step login");
    assert_eq!(
        result.post_login_url.as_deref(),
        Some(format!("{}/protected", server.base_url()).as_str())
    );
    let cookie = result.auth.cookie.expect("session cookie");
    assert!(cookie.contains("session=multi-step-session"));
    assert!(cookie.contains("stage=one"));
}
