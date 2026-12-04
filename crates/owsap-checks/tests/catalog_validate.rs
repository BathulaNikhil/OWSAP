use owsap_catalog::load_checks;
use owsap_checks::validate_catalog_kinds;

#[test]
fn catalog_validates() {
    let cat = load_checks().expect("load");
    assert!(cat.checks.len() >= 400);
    for kind in [
        "header_regex",
        "cookie_regex",
        "js_surface",
        "storage_inspect",
    ] {
        assert!(
            cat.checks.iter().any(|c| c.kind == kind),
            "catalog should include {kind} checks"
        );
    }
    validate_catalog_kinds(&cat).expect("kinds");
}
