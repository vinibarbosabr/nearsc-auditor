use std::path::PathBuf;

use nearsc::engine;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn non_default_feature_gate_goes_clean() {
    // `test` is declared in [features] and absent from `default`, so a
    // default/release build compiles `set_epoch` out: not on the
    // callable surface (the LiNEAR `set_epoch_height` class, #83).
    let result = engine::scan_path(&fixture("abi_cfg/feature_off"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn default_feature_gate_stays_flagged() {
    // `prod` is a default feature: the gate holds in default builds, so
    // the setter stays on the ABI.
    let result = engine::scan_path(&fixture("abi_cfg/default_gated"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(ids, vec!["NS012"], "default gate: {ids:?}");
}

#[test]
fn undeclared_feature_gate_stays_flagged() {
    // `test` is not declared in [features]; no invented evidence.
    let result = engine::scan_path(&fixture("abi_cfg/undeclared_gated"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(ids, vec!["NS012"], "undeclared gate: {ids:?}");
}

#[test]
fn compound_feature_gate_stays_flagged() {
    // A compound cfg is not a plain feature gate; conservative default.
    let result = engine::scan_path(&fixture("abi_cfg/compound_gated"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(ids, vec!["NS012"], "compound gate: {ids:?}");
}
