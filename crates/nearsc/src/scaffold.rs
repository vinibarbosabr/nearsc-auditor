//! Scaffold for new rules: `nearsc rules new <NSxxx> --out <dir>`.
//!
//! Emits a compile-clean matcher stub, the fixture pair, and the per-rule
//! test into `<out>`, mirroring the repository layout so a contributor can
//! run it at the repo root (or into a scratch dir and copy the tree).
//! Never edits existing files: the CATALOG entry, the `rules()` registry
//! line, and the docs/RULES.md section print to stdout for the
//! contributor to paste. Deterministic (byte-stable templates, no
//! timestamps) and offline.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};

use crate::rules::CATALOG;

/// Files emitted by [`scaffold`], under `--out`.
pub struct Scaffolded {
    pub matcher: PathBuf,
    pub fixture_vuln: PathBuf,
    pub fixture_fixed: PathBuf,
    pub test: PathBuf,
}

/// Validate a rule id: `NS` + three digits, not already in the catalog.
/// Returns the lowercase form (`ns015`).
pub fn validate_id(id: &str) -> Result<String> {
    let lower = id.trim().to_ascii_lowercase();
    let digits = lower.strip_prefix("ns").unwrap_or_default();
    if digits.len() != 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        bail!("rule id must be NS + three digits (e.g. NS015), got: {id}");
    }
    if CATALOG
        .iter()
        .any(|entry| entry.id.to_ascii_lowercase() == lower)
    {
        bail!("rule id {id} is already in the catalog; pick a free id");
    }
    Ok(lower)
}

/// The next free sequential id (max catalog id + 1), lowercase.
pub fn next_id() -> String {
    let max = CATALOG
        .iter()
        .filter_map(|entry| entry.id.strip_prefix("NS"))
        .filter_map(|n| n.parse::<u16>().ok())
        .max()
        .unwrap_or(0);
    format!("ns{:03}", max + 1)
}

/// Emit the scaffold into `out`, refusing to overwrite any existing file.
pub fn scaffold(id: &str, out: &Path) -> Result<Scaffolded> {
    let scaffolded = Scaffolded {
        matcher: out.join("crates/nearsc/src/rules").join(format!("{id}.rs")),
        fixture_vuln: out.join("tests/fixtures").join(id).join("vuln.rs"),
        fixture_fixed: out.join("tests/fixtures").join(id).join("fixed.rs"),
        test: out.join("crates/nearsc/tests").join(format!("{id}.rs")),
    };
    let files = [
        &scaffolded.matcher,
        &scaffolded.fixture_vuln,
        &scaffolded.fixture_fixed,
        &scaffolded.test,
    ];
    for file in files {
        if file.exists() {
            bail!("refusing to overwrite existing file: {}", file.display());
        }
    }
    let contents = [
        matcher_source(id),
        fixture_vuln(id),
        fixture_fixed(id),
        test_source(id),
    ];
    for (file, body) in files.into_iter().zip(contents) {
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
        fs::write(file, body).with_context(|| format!("cannot write {}", file.display()))?;
    }
    Ok(scaffolded)
}

/// The CATALOG entry snippet printed for the contributor to paste.
pub fn catalog_snippet(id: &str) -> String {
    let upper = id.to_ascii_uppercase();
    format!(
        r#"RuleMeta {{
    id: "{upper}",
    title: "TODO-kebab-title",
    severity: crate::finding::Severity::Medium, // TODO
    confidence: crate::finding::Confidence::Heuristic, // TODO
    matcher: Some("{id}"), // TODO: rename to the class module
    status: "shipped",
    refs: &["https://docs.near.org/TODO"],
}},"#
    )
}

/// The `rules()` registry line printed for the contributor to paste.
pub fn registry_snippet(id: &str) -> String {
    let struct_name = format!("RuleNs{}", &id[2..]);
    format!(
        "    &{id}::{struct_name}, // TODO: rename module + struct to the class name before registering"
    )
}

/// The docs/RULES.md section snippet printed for the contributor to paste.
pub fn rules_doc_snippet(id: &str) -> String {
    let upper = id.to_ascii_uppercase();
    format!(
        r#"## {upper}: TODO-kebab-title

- **Status:** shipped · **Matcher:** `{id}` (TODO: rename to the class module)
- **Severity:** medium (TODO) · **Confidence:** heuristic (TODO) · **Tags:** TODO
- **Detects:** TODO: the source shape
- **Why it matters:** TODO: impact + the public precedent
- **Detection:** TODO: how the matcher works
- **False positives:** TODO: known FP shapes + the guards the matcher credits
- **Refs:** TODO: links

---
"#
    )
}

/// The matcher stub. Compile-clean as written: only what the stub uses is
/// imported, and the struct is `pub` (no dead-code warning in a lib crate).
fn matcher_source(id: &str) -> String {
    let upper = id.to_ascii_uppercase();
    let struct_name = format!("RuleNs{}", &id[2..]);
    format!(
        r#"//! {upper}: TODO title (TODO kebab class name).
//!
//! TODO: one paragraph on why this class matters, citing the public
//! precedent (a shipped KB entry under crates/nearsc/data/, or a
//! campaign file:line ledger). Evidence bar: no precedent, no rule.
//!
//! TODO: v0.2 scope note: the exact source shape the matcher credits,
//! and what it deliberately does not credit. Worked example:
//! insecure_randomness.rs.

use super::Rule;
use crate::engine::FileContext;
use crate::finding::Finding;

// TODO: rename the module and struct to the class name
// (see one_yocto_missing.rs for the shape).
pub struct {struct_name};

impl Rule for {struct_name} {{
    fn id(&self) -> &'static str {{
        "{upper}"
    }}

    fn check(&self, _context: &FileContext) -> Vec<Finding> {{
        // TODO: implement detection. Pure function over `FileContext`:
        // no I/O, no network, no execution. Add TITLE/REFS consts when
        // the finding message uses them (see one_yocto_missing.rs).
        Vec::new()
    }}
}}
"#
    )
}

fn fixture_vuln(id: &str) -> String {
    let upper = id.to_ascii_uppercase();
    format!(
        "// TODO({id}): the smallest source that emits exactly {upper} once the
// matcher is implemented. One behavior per fixture pair; copy the shape
// from tests/fixtures/ns001/vuln.rs. This stub parses clean and emits
// nothing, so the scaffolded test stays red until the rule is real (by
// design).
"
    )
}

fn fixture_fixed(_id: &str) -> String {
    "// TODO: the patched twin; must emit nothing once the matcher is
// implemented. See tests/fixtures/ns001/fixed.rs for the shape.
"
    .to_string()
}

fn test_source(id: &str) -> String {
    let upper = id.to_ascii_uppercase();
    format!(
        r#"use std::path::PathBuf;

use nearsc::engine;

fn fixture(name: &str) -> PathBuf {{
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}}

#[test]
fn vulnerable_fixture_emits_exactly_{id}() {{
    let result = engine::scan_path(&fixture("{id}/vuln.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {{:?}}",
        result.parse_errors
    );
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(ids, vec!["{upper}"], "{{ids:?}}");
}}

#[test]
fn fixed_fixture_emits_nothing() {{
    let result = engine::scan_path(&fixture("{id}/fixed.rs"));
    assert!(
        result.parse_errors.is_empty(),
        "unexpected parse errors: {{:?}}",
        result.parse_errors
    );
    assert!(result.findings.is_empty(), "{{:?}}", result.findings);
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_id_normalizes_and_rejects() {
        assert!(validate_id("NS15").is_err());
        assert!(validate_id("rules").is_err());
        assert!(validate_id("NS0001").is_err());
        assert!(validate_id("NS014").is_err()); // already shipped
        assert_eq!(validate_id("NS099").unwrap(), "ns099");
    }

    #[test]
    fn next_id_follows_the_catalog() {
        assert_eq!(next_id(), "ns015");
    }
}
