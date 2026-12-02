use std::path::PathBuf;

use nearsc::engine;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn vulnerable_fixture_emits_exactly_ns012() {
    let result = engine::scan_path(&fixture("ns012/vuln.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(ids, vec!["NS012"]);
    assert!(result.findings[0].message.contains("set_fee"));
    assert_eq!(
        result.findings[0].severity,
        nearsc::finding::Severity::Medium
    );
    assert_eq!(
        result.findings[0].confidence,
        nearsc::finding::Confidence::Heuristic
    );
}

#[test]
fn fixed_fixture_emits_nothing() {
    let result = engine::scan_path(&fixture("ns012/fixed.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn manual_guard_satisfies_the_rule() {
    let result = engine::scan_path(&fixture("ns012/manual_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn internal_and_non_near_impl_setters_are_not_flagged() {
    // ABI gate: internal helpers and non-`#[near]` impls are not
    // attacker-callable, so setter-named shapes there are not NS012
    // findings (the sputnikdao2 `Policy::update_*` shape).
    let result = engine::scan_path(&fixture("ns012/not_exported.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn owner_field_guard_satisfies_the_rule() {
    // The guard shape the NS012 message recommends: predecessor compared
    // against contract state (the owner field).
    let result = engine::scan_path(&fixture("ns012/owner_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn owner_getter_guard_satisfies_the_rule() {
    // The factory-2 shape: the predecessor is compared against
    // `self.get_owner()`, a method call, instead of the `self.owner` field.
    // Same guard, different spelling.
    let result = engine::scan_path(&fixture("ns012/owner_getter_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn delegated_owner_guard_helper_satisfies_the_rule() {
    // The sputnikdao-factory2 shape: the setter calls a same-file
    // `assert_owner()` helper that performs the predecessor-vs-owner check.
    // The helper's own body carries the guard.
    let result = engine::scan_path(&fixture("ns012/delegated_owner_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn non_guard_helper_caller_stays_flagged() {
    // A `self.assert_*()` call is credited only when the same-file helper
    // actually performs a caller check; otherwise the setter stays a
    // finding (no over-crediting).
    let result = engine::scan_path(&fixture("ns012/delegated_helper_not_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(
        ids,
        vec!["NS012"],
        "unguarded setter must stay flagged: {ids:?}"
    );
}

#[test]
fn state_write_body_defers_to_ns006() {
    let result = engine::scan_path(&fixture("ns012/defers_to_ns006.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(ids, vec!["NS006"], "NS012 must defer to NS006: {ids:?}");
}

#[test]
fn crate_scoped_chain_satisfies_the_rule() {
    // The PotLock campaign shape (issue #83): the setter delegates through
    // assert_admin_or_greater -> is_* chain defined in a sibling file of
    // the same crate. The crate-scoped index must credit it.
    let path = fixture("ns012/delegated_admin_chain");
    let result = engine::scan_path(&path);
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn chain_without_a_caller_check_stays_flagged() {
    // Negative control: the chain's leaf checks configuration, not the
    // caller. No credit anywhere in the chain; the setter stays a finding.
    let path = fixture("ns012/delegated_chain_not_guard");
    let result = engine::scan_path(&path);
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(
        ids,
        vec!["NS012"],
        "broken chain must stay flagged: {ids:?}"
    );
}

#[test]
fn helper_in_a_sibling_crate_does_not_credit() {
    // Isolation: the index is crate-scoped, never workspace-scoped; the
    // helper in beta/ must not credit alpha's setter.
    let path = fixture("ns012/crate_isolation/alpha");
    let result = engine::scan_path(&path);
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(
        ids,
        vec!["NS012"],
        "cross-crate credit is forbidden: {ids:?}"
    );
}

#[test]
fn withdraw_all_self_custody_payout_goes_clean() {
    // The LiNEAR `withdraw_all` shape (issue #83): the payout is routed
    // through `internal_withdraw`, which binds
    // `env::predecessor_account_id()` and transfers to that binding, so
    // the withdrawal pays the caller's own account. Not a privileged
    // move; NS012 stays silent.
    let result = engine::scan_path(&fixture("ns012/withdraw_self_custody.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn withdraw_to_a_parameter_stays_flagged() {
    // Negative control A: the helper pays a method parameter's account,
    // not the predecessor. The flag stays.
    let result = engine::scan_path(&fixture("ns012/withdraw_to_parameter.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(
        ids,
        vec!["NS012"],
        "parameter payout must stay flagged: {ids:?}"
    );
}

#[test]
fn withdraw_to_a_state_field_stays_flagged() {
    // Negative control B: the payout targets a state field. The flag
    // stays.
    let result = engine::scan_path(&fixture("ns012/withdraw_to_state.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(
        ids,
        vec!["NS012"],
        "state-field payout must stay flagged: {ids:?}"
    );
}

#[test]
fn withdraw_predecessor_reread_payout_goes_clean() {
    // The Meta Pool `withdraw_all` shape (issue #83, target 5/8): the
    // flagged body passes only the amount; the helper chain re-reads
    // `env::predecessor_account_id()` at the transfer site
    // (`Promise::new(env::predecessor_account_id()).transfer(..)`), so the
    // withdrawal pays the caller's own account. Not a privileged move;
    // NS012 stays silent.
    let result = engine::scan_path(&fixture("ns012/withdraw_predecessor_reread.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn withdraw_reread_paying_a_state_field_stays_flagged() {
    // Negative control for the re-read credit: the helper re-reads the
    // predecessor for the account lookup, but the transfer targets a
    // state field. The payout is not the caller's own account; the flag
    // stays.
    let result = engine::scan_path(&fixture("ns012/withdraw_reread_to_state.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(
        ids,
        vec!["NS012"],
        "re-read helper paying a state field must stay flagged: {ids:?}"
    );
}

#[test]
fn delegated_is_named_guard_helper_satisfies_the_rule() {
    // The Ref Finance campaign shape (issue #83, target 6/8): the mutator
    // calls `self.is_owner_or_guardians()` inside `assert!`; the `is_*`
    // helper's body is the predecessor-vs-state check, credited through
    // the crate `is_*` guard index.
    let result = engine::scan_path(&fixture("ns012/delegated_is_named_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn is_named_bookkeeping_helper_stays_flagged() {
    // Negative control: an `is_*`-named helper whose body reads
    // configuration, not the caller. The flag stays.
    let result = engine::scan_path(&fixture("ns012/is_named_helper_not_guard.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(
        ids,
        vec!["NS012"],
        "is_* bookkeeping helper must keep the setter flagged: {ids:?}"
    );
}
