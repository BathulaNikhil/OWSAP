#[cfg(feature = "browser")]
use owsap_scan_lib::browser::browser_probe;

#[cfg(feature = "browser")]
use std::net::{TcpListener, TcpStream};
#[cfg(feature = "browser")]
use std::path::PathBuf;
#[cfg(feature = "browser")]
use std::process::{Child, Command, Stdio};
#[cfg(feature = "browser")]
use std::time::{Duration, Instant};

#[cfg(feature = "browser")]
struct LabGuard(Child);

#[cfg(feature = "browser")]
impl Drop for LabGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(feature = "browser")]
fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("Cargo.toml").exists())
        .unwrap()
        .to_path_buf()
}

#[cfg(feature = "browser")]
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

#[cfg(feature = "browser")]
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

    let root = workspace_root();
    let status = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args(["build", "-p", "owsap-lab"])
        .status()
        .expect("build owsap-lab");
    assert!(status.success(), "owsap-lab build failed");
    target_profile_dir().unwrap().join(exe_name)
}

#[cfg(feature = "browser")]
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(feature = "browser")]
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

#[cfg(feature = "browser")]
#[tokio::test]
async fn browser_probe_flags_actual_lab_dom_xss_lesson() {
    let port = free_port();
    let lab_dir = std::env::temp_dir().join(format!(
        "owsap-lab-browser-e2e-{}-{}",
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

    let mut frontier = Vec::new();
    let findings = browser_probe(
        &format!("http://127.0.0.1:{port}/lab/dom-xss?q=hello"),
        &mut frontier,
        25,
    )
    .await;

    if findings
        .iter()
        .any(|finding| finding.check_id.as_deref() == Some("CHK-BROWSER-UNAVAILABLE"))
    {
        // Feature-gated browser tests skip cleanly when Chromium is absent.
        return;
    }

    assert!(
        findings
            .iter()
            .any(|finding| finding.check_id.as_deref() == Some("CHK-BROWSER-DOM-XSS-REFLECTED")),
        "expected actual lab DOM XSS finding, got: {findings:?}"
    );
}
