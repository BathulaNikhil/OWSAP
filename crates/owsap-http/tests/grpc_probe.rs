//! gRPC reflection probe integration tests against the mock h2 server.

use owsap_http::grpc::probe_grpc_reflection;
use owsap_http::ClientConfig;
use owsap_test_support::spawn_grpc_reflection;

fn cfg() -> ClientConfig {
    ClientConfig {
        allow_private: true,
        ..ClientConfig::default()
    }
}

#[tokio::test]
async fn reflection_enumerates_services_and_methods() {
    let server = spawn_grpc_reflection(vec![
        "greeter.Greeter".into(),
        "grpc.reflection.v1.ServerReflection".into(),
    ])
    .await;
    let report = probe_grpc_reflection(&server.base_url(), &cfg()).await;
    assert!(report.error.is_none(), "error: {:?}", report.error);
    assert!(report.reflection);
    assert!(report.cleartext, "http:// is cleartext h2c");
    assert!(report.services.contains(&"greeter.Greeter".to_string()));
    let names: Vec<String> = report.methods.iter().map(|m| m.to_string()).collect();
    assert!(
        names.contains(&"greeter.Greeter.Echo".to_string()),
        "methods: {names:?}"
    );
    assert!(
        names.contains(&"greeter.Greeter.Health".to_string()),
        "methods: {names:?}"
    );
}

#[tokio::test]
async fn ssrf_blocks_metadata_host_by_default() {
    let cfg = ClientConfig::default();
    let report = probe_grpc_reflection("http://169.254.169.254:50", &cfg).await;
    assert!(report.error.is_some());
    assert!(!report.reflection);
}
