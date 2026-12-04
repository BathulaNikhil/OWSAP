//! Criterion benchmarks: check runner, spider link extraction, audit
//! parsers, secrets/SAST scanning and report rendering.
//!
//! Bench names are the keys in `budgets.json` (`benches_ns`); keep them
//! in sync. Everything is offline except the check-runner bench, which
//! talks to an in-process loopback mock server.

use criterion::{criterion_group, criterion_main, Criterion};
use owsap_bench::{go_sum, html_page, npm_lock, requirements_txt, source_text, synthetic_report};
use owsap_checks::{run_checks_on_url, validate_catalog_kinds, RunOptions};
use std::hint::black_box;

/// This workspace's own lockfile: a real-world Cargo.lock input.
const CARGO_LOCK: &str = include_str!("../../../Cargo.lock");

fn catalog(c: &mut Criterion) {
    c.bench_function("catalog_load_validate", |b| {
        b.iter(|| {
            let cat = owsap_catalog::load_checks().expect("catalog");
            validate_catalog_kinds(&cat).expect("valid");
            black_box(cat.checks.len())
        })
    });
}

fn check_runner(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let server = rt.block_on(owsap_test_support::MockServer::spawn_secure_headers());
    let target = format!("http://{}/", server.addr);
    let opts = RunOptions {
        passive_only: true,
        include_active: false,
        allow_private: true,
        request_delay_ms: 0,
        ..RunOptions::default()
    };
    c.bench_function("check_runner_passive_l1_loopback", |b| {
        b.iter(|| {
            let findings = rt.block_on(run_checks_on_url(&target, &opts)).expect("run");
            black_box(findings.len())
        })
    });
}

fn spider(c: &mut Criterion) {
    let html = html_page(500);
    c.bench_function("spider_extract_links_500", |b| {
        b.iter(|| {
            black_box(owsap_http::same_origin_links(
                "https://bench.example/",
                &html,
                1000,
            ))
        })
    });
}

fn audit_parsers(c: &mut Criterion) {
    let npm = npm_lock(2000);
    let req = requirements_txt(2000);
    let go = go_sum(1000);
    c.bench_function("audit_parse_cargo_lock", |b| {
        b.iter(|| black_box(owsap_audit_lib::parse_cargo_lock_str(CARGO_LOCK).expect("cargo")))
    });
    c.bench_function("audit_parse_npm_lock_2000", |b| {
        b.iter(|| black_box(owsap_audit_lib::parse_npm_lock_str(&npm).expect("npm")))
    });
    c.bench_function("audit_parse_requirements_2000", |b| {
        b.iter(|| black_box(owsap_audit_lib::parse_requirements_txt(&req)))
    });
    c.bench_function("audit_parse_go_sum_1000", |b| {
        b.iter(|| black_box(owsap_audit_lib::parse_go_sum(&go)))
    });
}

fn scanners(c: &mut Criterion) {
    let text = source_text(2000);
    c.bench_function("secrets_scan_2000_lines", |b| {
        b.iter(|| black_box(owsap_secrets::scan_text("bench.rs", &text)))
    });
    c.bench_function("sast_scan_2000_lines", |b| {
        b.iter(|| black_box(owsap_sast::scan_text("bench.rs", &text)))
    });
}

fn reports(c: &mut Criterion) {
    let report = synthetic_report(200);
    c.bench_function("report_markdown_200", |b| {
        b.iter(|| black_box(owsap_report::to_markdown(&report)))
    });
    c.bench_function("report_sarif_200", |b| {
        b.iter(|| black_box(owsap_report::to_sarif(&report)))
    });
    c.bench_function("vuln_ingest_200", |b| {
        b.iter(|| {
            let mut store = owsap_vulns::VulnStore::default();
            black_box(store.ingest_report(&report))
        })
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(30);
    targets = catalog, check_runner, spider, audit_parsers, scanners, reports
}
criterion_main!(benches);
