use std::path::PathBuf;

use nearsc::engine;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn vulnerable_fixture_emits_exactly_ns002() {
    let result = engine::scan_path(&fixture("ns002/vuln.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(ids, vec!["NS002"]);
    assert!(result.findings[0].message.contains("on_result"));
    assert_eq!(result.findings[0].severity, nearsc::finding::Severity::High);
    assert_eq!(
        result.findings[0].confidence,
        nearsc::finding::Confidence::Spec
    );
}

#[test]
fn single_file_scan_keeps_the_file_path() {
    let file = fixture("ns002/vuln.rs");
    let result = engine::scan_path(&file);
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert_eq!(result.findings.len(), 1, "{:?}", result.findings);
    assert_eq!(
        result.findings[0].file,
        file.to_string_lossy().replace('\\', "/")
    );
}

#[test]
fn manual_guard_fixture_emits_nothing() {
    let result = engine::scan_path(&fixture("ns002/manual_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn fixed_fixture_emits_nothing() {
    let result = engine::scan_path(&fixture("ns002/fixed.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn example_contract_flags_callback_not_private() {
    let result = engine::scan_path(&fixture("../../examples/vulnerable-contract"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    // NS002 stays as the shippable containment assertion here; NS001/NS003/
    // NS005/NS006 assert their own seeds in their per-rule test files.
    assert!(
        ids.contains(&"NS002"),
        "NS002 missing from example contract scan: {ids:?}"
    );
    let ns002 = result
        .findings
        .iter()
        .find(|finding| finding.rule_id == "NS002")
        .expect("NS002 finding");
    assert!(ns002.message.contains("on_deposit_complete"));
}

#[test]
fn free_fn_guard_helper_satisfies_the_rule() {
    // The Meta Pool campaign shape (issue #83, target 5/8): the callback
    // opens with the crate free helper `assert_callback_calling()` whose
    // body is the predecessor-vs-current comparison. The manual guard is
    // source-visible; NS002 stays silent.
    let result = engine::scan_path(&fixture("ns002/free_helper_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn free_fn_bookkeeping_helper_stays_flagged() {
    // Negative control: a guard-sounding free helper whose body only
    // reads the predecessor never credits the callback. The flag stays.
    let result = engine::scan_path(&fixture("ns002/free_helper_not_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(
        ids,
        vec!["NS002"],
        "bookkeeping free helper must keep the callback flagged: {ids:?}"
    );
}
