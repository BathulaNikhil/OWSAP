//! Audit path: secrets-in-config and SAST-lite findings merge into the
//! audit report, secrets stay redacted, and lockfiles (checksum noise)
//! do not trigger secret findings.

use owsap_audit_lib::audit_path;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn temp_project() -> PathBuf {
    // A monotonic counter keeps parallel tests apart (Windows clock
    // resolution is too coarse for timestamps alone).
    let seq = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "owsap-audit-r8-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        seq
    ));
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[tokio::test]
async fn audit_flags_secrets_and_sast_redacted() {
    let root = temp_project();
    fs::write(
        root.join("Cargo.lock"),
        "# synthetic\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .expect("write lockfile");
    fs::write(
        root.join("config.toml"),
        "db_password = \"s3cr3t-value-here\"\nregion = \"us-east-1\"\n",
    )
    .expect("write config");
    fs::write(
        root.join("main.rs"),
        "fn f() {\n    let q = format!(\"SELECT * FROM t WHERE id = '{}'\", 1);\n    let _ = unsafe { 1 };\n}\n",
    )
    .expect("write source");

    let report = audit_path(&root, true, 10).await.expect("audit");
    let ids: Vec<&str> = report
        .findings
        .iter()
        .map(|f| f.check_id.as_deref().unwrap_or(""))
        .collect();
    assert!(
        ids.contains(&"CHK-SECRET-EXPOSED"),
        "config secret finding missing: {ids:?}"
    );
    assert!(
        ids.contains(&"SAST-SQL-FORMAT") || ids.contains(&"SAST-UNSAFE"),
        "sast advisory missing: {ids:?}"
    );
    let json = serde_json::to_value(&report).expect("serialize");
    let text = json.to_string();
    assert!(
        !text.contains("s3cr3t-value-here"),
        "audit report must not contain secret bytes"
    );
    // Lockfile checksum lines (none here) — but the lockfile itself must
    // not produce a secrets finding on its own path.
    for f in &report.findings {
        assert!(
            f.target
                .as_deref()
                .map(|t| !t.contains("Cargo.lock"))
                .unwrap_or(true),
            "lockfile must never be a secret target"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn lockfile_checksum_noise_not_flagged() {
    let root = temp_project();
    // A realistic lockfile checksum line must not be treated as a secret.
    fs::write(
        root.join("Cargo.lock"),
        "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nchecksum = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"\n",
    )
    .expect("write lockfile");
    fs::write(root.join("main.rs"), "fn main() {}\n").expect("write source");
    let report = audit_path(&root, true, 10).await.expect("audit");
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("CHK-SECRET-EXPOSED")),
        "lockfile must be excluded from secrets scanning"
    );
    let _ = fs::remove_dir_all(&root);
}
