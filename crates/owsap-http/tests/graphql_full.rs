//! GraphQL full probe integration tests against the mock server.

use owsap_http::graphql::probe_graphql_full;
use owsap_http::{AuthProfile, ClientConfig};
use owsap_test_support::MockServer;

fn cfg() -> ClientConfig {
    ClientConfig {
        allow_private: true,
        ..ClientConfig::default()
    }
}

#[tokio::test]
async fn anon_allowed_reports_no_auth_data_and_abuse_accepted() {
    let server = MockServer::spawn_graphql(false).await;
    let endpoint = format!("{}/graphql", server.base_url());
    let report = probe_graphql_full(&endpoint, &cfg()).await;
    assert!(report.error.is_none(), "error: {:?}", report.error);
    assert!(report.introspection);
    assert_eq!(report.query_fields, vec!["node".to_string()]);
    assert_eq!(report.mutation_fields, vec!["echo".to_string()]);
    assert!(report.no_auth_data.contains(&"node".to_string()));
    assert!(report.depth_accepted, "recursive depth must return data");
    assert!(report.alias_abuse_accepted, "alias abuse must return data");
}

#[tokio::test]
async fn auth_required_differs_by_credentials() {
    let server = MockServer::spawn_graphql(true).await;
    let endpoint = format!("{}/graphql", server.base_url());
    let anon = probe_graphql_full(&endpoint, &cfg()).await;
    assert!(anon.introspection);
    assert!(anon.no_auth_data.is_empty());
    assert!(anon.executed.is_empty());

    let mut authed_cfg = cfg();
    authed_cfg.auth = AuthProfile {
        headers: vec![("Authorization".into(), "Bearer test-token".into())],
        cookie: None,
        basic: None,
    };
    let authed = probe_graphql_full(&endpoint, &authed_cfg).await;
    assert!(
        authed.executed.contains(&"node".to_string()),
        "executed: {:?}",
        authed.executed
    );
    assert!(authed.no_auth_data.is_empty());
}
