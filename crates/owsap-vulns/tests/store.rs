use owsap_core::{Finding, RunReport, Severity};
use owsap_vulns::{
    fingerprint, ingest, normalize_target, set_status, trend_table, Status, TrendBy, VulnError,
    VulnStore,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn temp_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "owsap-vulns-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn finding(check: &str, title: &str, target: &str) -> Finding {
    let mut f = Finding::new(check, title, Severity::Medium, "summary");
    f.target = Some(target.to_string());
    f.top10 = vec!["A05".into()];
    f
}

fn run(id: &str, target: &str, findings: Vec<Finding>) -> RunReport {
    let mut r = RunReport::new("scan", target, findings);
    r.meta.id = id.to_string();
    r
}

#[test]
fn fingerprint_ignores_query_and_fragment_but_not_title() {
    let a = finding("CHK-X", "Missing header", "https://x.test/p?id=1#a");
    let b = finding("CHK-X", "Missing header", "https://x.test/p?id=2");
    let c = finding("CHK-X", "Other title", "https://x.test/p");
    assert_eq!(fingerprint(&a), fingerprint(&b));
    assert_ne!(fingerprint(&a), fingerprint(&c));
    assert_eq!(normalize_target("src/a.toml:12"), "src/a.toml:12");
}

#[test]
fn status_lifecycle_new_fixed_reopened_accepted() {
    let mut store = VulnStore::default();
    let a = || finding("CHK-A", "A", "https://x.test/");
    let b = || finding("CHK-B", "B", "https://x.test/");
    let fp_a = fingerprint(&a());
    let fp_b = fingerprint(&b());

    let s1 = store.ingest_report(&run("r1", "https://x.test/", vec![a(), b()]));
    assert_eq!((s1.new, s1.seen, s1.fixed, s1.reopened), (2, 0, 0, 0));

    // B disappears -> fixed; A seen again.
    let s2 = store.ingest_report(&run("r2", "https://x.test/", vec![a()]));
    assert_eq!((s2.new, s2.seen, s2.fixed), (0, 1, 1));
    assert_eq!(store.vulns[&fp_b].status, Status::Fixed);
    assert_eq!(store.vulns[&fp_a].count, 2);
    assert_eq!(store.vulns[&fp_a].first_run, "r1");
    assert_eq!(store.vulns[&fp_a].last_run, "r2");

    // B returns -> regression back to New.
    let s3 = store.ingest_report(&run("r3", "https://x.test/", vec![a(), b()]));
    assert_eq!(s3.reopened, 1);
    assert_eq!(store.vulns[&fp_b].status, Status::New);

    // Accepted is sticky even when the finding vanishes.
    store.set_status(&fp_a, Status::Accepted).unwrap();
    let s4 = store.ingest_report(&run("r4", "https://x.test/", vec![]));
    assert_eq!(s4.fixed, 1, "only B (new) becomes fixed");
    assert_eq!(store.vulns[&fp_a].status, Status::Accepted);
    assert_eq!(store.vulns[&fp_b].status, Status::Fixed);
}

#[test]
fn other_scope_never_marks_fixed() {
    let mut store = VulnStore::default();
    store.ingest_report(&run(
        "r1",
        "https://one.test/",
        vec![finding("CHK-A", "A", "https://one.test/")],
    ));
    let s = store.ingest_report(&run("r2", "https://two.test/", vec![]));
    assert_eq!(s.fixed, 0);
}

#[test]
fn duplicates_within_a_run_count_once() {
    let mut store = VulnStore::default();
    let f = || finding("CHK-A", "A", "https://x.test/p?x=1");
    let g = || finding("CHK-A", "A", "https://x.test/p?x=2");
    let s = store.ingest_report(&run("r1", "https://x.test/", vec![f(), g()]));
    assert_eq!(s.new, 1);
    assert_eq!(store.trends[0].total, 1);
}

#[test]
fn ingest_is_idempotent_per_run_and_persists() {
    let dir = temp_dir();
    let r = run("same", "https://x.test/", vec![finding("CHK-A", "A", "t")]);
    let first = ingest(&dir, &r).unwrap();
    assert_eq!(first.new, 1);
    let again = ingest(&dir, &r).unwrap();
    assert!(again.skipped);

    let store = VulnStore::load(&dir).unwrap();
    assert_eq!(store.vulns.len(), 1);
    assert_eq!(store.trends.len(), 1);
    assert_eq!(store.vulns.values().next().unwrap().count, 1);
    assert!(!dir.join("store.json.tmp").exists(), "temp file renamed");

    let fp = store.vulns.keys().next().unwrap().clone();
    set_status(&dir, &fp, Status::Accepted).unwrap();
    assert_eq!(
        VulnStore::load(&dir).unwrap().vulns[&fp].status,
        Status::Accepted
    );
    assert!(matches!(
        set_status(&dir, "nope", Status::Fixed),
        Err(VulnError::NotFound(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_store_is_an_error_not_silently_reset() {
    let dir = temp_dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("store.json"), "{not json").unwrap();
    assert!(matches!(VulnStore::load(&dir), Err(VulnError::Json(_))));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trend_table_groups_by_check_and_limits() {
    let mut store = VulnStore::default();
    store.ingest_report(&run(
        "r1",
        "t",
        vec![finding("CHK-A", "A", "t"), finding("CHK-B", "B", "t")],
    ));
    store.ingest_report(&run("r2", "t", vec![finding("CHK-A", "A", "t")]));
    store.ingest_report(&run("r3", "t", vec![]));

    let all = trend_table(&store, TrendBy::Check, 10);
    assert_eq!(all[0], ("CHK-A".to_string(), vec![1, 1, 0]));
    assert_eq!(all[1], ("CHK-B".to_string(), vec![1, 0, 0]));

    let last2 = trend_table(&store, TrendBy::Severity, 2);
    assert_eq!(last2, vec![("medium".to_string(), vec![1, 0])]);

    let top = trend_table(&store, TrendBy::Top10, 3);
    assert_eq!(top[0], ("A05".to_string(), vec![2, 1, 0]));
}

#[test]
fn status_and_trendby_parse() {
    assert_eq!("Accepted".parse::<Status>().unwrap(), Status::Accepted);
    assert!("maybe".parse::<Status>().is_err());
    assert_eq!("top10".parse::<TrendBy>().unwrap(), TrendBy::Top10);
    assert!("x".parse::<TrendBy>().is_err());
}
