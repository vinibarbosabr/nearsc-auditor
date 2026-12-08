use nearsc::scaffold;

#[test]
fn validates_id_shape_and_rejects_catalog_ids() {
    assert!(scaffold::validate_id("NS15").is_err());
    assert!(scaffold::validate_id("rules").is_err());
    assert!(scaffold::validate_id("NS0001").is_err());
    assert!(scaffold::validate_id("NS014").is_err()); // already shipped
    assert_eq!(scaffold::validate_id("NS099").unwrap(), "ns099");
}

#[test]
fn next_id_follows_the_catalog() {
    assert_eq!(scaffold::next_id(), "ns015");
}

#[test]
fn scaffold_emits_all_files_and_refuses_to_clobber() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path();
    let done = scaffold::scaffold("ns015", out).unwrap();
    for path in [
        &done.matcher,
        &done.fixture_vuln,
        &done.fixture_fixed,
        &done.test,
    ] {
        assert!(path.is_file(), "missing {}", path.display());
    }
    let matcher = std::fs::read_to_string(&done.matcher).unwrap();
    assert!(matcher.contains("pub struct RuleNs015"));
    // second run must refuse to overwrite
    assert!(scaffold::scaffold("ns015", out).is_err());
}

#[test]
fn scaffold_output_is_deterministic() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    scaffold::scaffold("ns016", a.path()).unwrap();
    scaffold::scaffold("ns016", b.path()).unwrap();
    for rel in [
        "crates/nearsc/src/rules/ns016.rs",
        "tests/fixtures/ns016/vuln.rs",
        "tests/fixtures/ns016/fixed.rs",
        "crates/nearsc/tests/ns016.rs",
    ] {
        assert_eq!(
            std::fs::read(a.path().join(rel)).unwrap(),
            std::fs::read(b.path().join(rel)).unwrap()
        );
    }
}
