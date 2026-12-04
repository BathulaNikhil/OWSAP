use owsap_catalog::CheckLevel;
use owsap_checks::{run_checks_on_url, RunOptions};
use owsap_http::{perform_form_login, ClientConfig, FormLoginConfig};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct LabGuard(Child);

impl Drop for LabGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("Cargo.toml").exists())
        .unwrap()
        .to_path_buf()
}

fn target_profile_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|current| {
        current
            .ancestors()
            .find(|ancestor| {
                ancestor
                    .file_name()
                    .is_some_and(|name| name == "debug" || name == "release")
            })
            .map(|ancestor| ancestor.to_path_buf())
    })
}

fn lab_exe() -> PathBuf {
    let exe_name = if cfg!(windows) {
        "owsap-lab.exe"
    } else {
        "owsap-lab"
    };
    if let Some(profile_dir) = target_profile_dir() {
        let candidate = profile_dir.join(exe_name);
        if candidate.exists() {
            return candidate;
        }
    }

    // `cargo test -p owsap-scan-lib` does not necessarily build sibling
    // workspace binaries. Build the lab once when it is missing so the
    // real endpoint is exercised instead of silently skipped.
    let root = workspace_root();
    let status = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args(["build", "-p", "owsap-lab"])
        .status()
        .expect("build owsap-lab");
    assert!(status.success(), "owsap-lab build failed");

    target_profile_dir().unwrap().join(exe_name)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_lab(port: u16, child: &mut Child) {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        if let Some(status) = child.try_wait().expect("poll lab") {
            panic!("lab exited early with {status:?}");
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("lab did not become ready on port {port}");
}

#[tokio::test]
async fn form_login_against_actual_lab_and_authenticated_crawl() {
    let port = free_port();
    let lab_dir = std::env::temp_dir().join(format!(
        "owsap-lab-auth-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&lab_dir).unwrap();

    let mut child = Command::new(lab_exe())
        .current_dir(&lab_dir)
        .args(["serve", "--port", &port.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn owsap-lab");
    wait_for_lab(port, &mut child);
    let _lab = LabGuard(child);

    let base = format!("http://127.0.0.1:{port}");
    let cfg = ClientConfig {
        allow_private: true,
        ..ClientConfig::default()
    };
    let login = FormLoginConfig {
        login_url: format!("{base}/lab/login"),
        username_field: "username".into(),
        password_field: "password".into(),
        steps: Vec::new(),
    };

    // codeql[rust/hard-coded-cryptographic-value] -- lab fixture credential, test only.
    let result = perform_form_login(&cfg, &login, "demo", "demo")
        .await
        .expect("actual lab login");
    assert_eq!(
        result.post_login_url.as_deref(),
        Some(format!("{base}/lab/profile").as_str())
    );
    assert!(
        result
            .auth
            .cookie
            .as_deref()
            .is_some_and(|cookie| cookie.contains("session=demo-training-token")),
        "lab session cookie: {:?}",
        result.auth.cookie
    );
    // codeql[rust/hard-coded-cryptographic-value] -- lab fixture credential, test only.
    let err = perform_form_login(&cfg, &login, "demo", "wrong-password")
        .await
        .expect_err("wrong lab credentials must fail");
    assert!(
        !err.to_string().contains("wrong-password"),
        "login errors must not contain credentials: {err}"
    );

    let findings = run_checks_on_url(
        &format!("{base}/lab/profile"),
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
    .expect("authenticated lab crawl");
    // The lab page has no CSP header, so this finding proves the crawl ran
    // against the lab endpoint reached after real form login.
    assert!(
        findings
            .iter()
            .any(|finding| finding.check_id.as_deref() == Some("CHK-HDR-CSP")),
        "expected CSP finding on lab profile: {findings:?}"
    );
}
