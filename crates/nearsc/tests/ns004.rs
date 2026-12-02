use std::path::PathBuf;

use nearsc::engine;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn vulnerable_fixture_emits_exactly_ns004() {
    let result = engine::scan_path(&fixture("ns004/vuln.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(ids, vec!["NS004"]);
    assert!(result.findings[0].message.contains("on_payout"));
    assert_eq!(result.findings[0].severity, nearsc::finding::Severity::High);
    assert_eq!(
        result.findings[0].confidence,
        nearsc::finding::Confidence::Heuristic
    );
}

#[test]
fn fixed_fixture_emits_nothing() {
    let result = engine::scan_path(&fixture("ns004/fixed.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn let_else_abort_counts_as_failed_handling() {
    // The sputnikdao2 `update` shape: `let PromiseResult::Successful(..) =
    // env::promise_result(0) else { panic }`. The else block must diverge,
    // so state never advances on `Failed`; not a finding.
    let result = engine::scan_path(&fixture("ns004/let_else.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn example_contract_flags_unchecked_promise_result() {
    let result = engine::scan_path(&fixture("../../examples/vulnerable-contract"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ns004 = result
        .findings
        .iter()
        .find(|finding| finding.rule_id == "NS004")
        .expect("NS004 finding");
    assert!(ns004.message.contains("on_deposit_result"));
}

#[test]
fn wildcard_abort_arm_is_failure_handling() {
    // The Ref Finance `update_token_rate_callback` shape (issue #83,
    // target 6/8): the wildcard arm aborts, so no state can advance on
    // `PromiseResult::Failed`. NS004 stays silent on this fixture.
    let result = engine::scan_path(&fixture("ns004/wildcard_abort.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert!(
        !ids.contains(&"NS004"),
        "an aborting wildcard arm is failure handling: {ids:?}"
    );
}

#[test]
fn wildcard_return_arm_stays_flagged() {
    // Negative control (the Meta Pool `is_promise_success` shape): the
    // wildcard arm returns a value instead of aborting. NS004 keeps
    // flagging.
    let result = engine::scan_path(&fixture("ns004/wildcard_return.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert!(
        ids.contains(&"NS004"),
        "a non-aborting wildcard arm must stay flagged: {ids:?}"
    );
}
