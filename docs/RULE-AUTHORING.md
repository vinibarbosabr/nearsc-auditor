# Rule authoring: from precedent to merged rule

> **Status:** shipped guide (2026-12-08), companion to the `nearsc rules new` scaffold. This documents how the v0.1/v0.2 rules were actually built. If this page and the code disagree, the code wins; open an issue.

Everything a rule needs, in the order the repository builds it:

```bash
cargo run -p nearsc -- rules new NS015 --out .
```

The scaffold emits a compile-clean matcher stub, the fixture pair, and the per-rule test, and prints the three registration snippets (CATALOG entry, `rules()` line, docs/RULES.md section) to stdout. It never edits existing files and refuses to overwrite. Run it at the repository root, or into a scratch directory and copy the tree in.

## 0. The evidence bar

Before any code: a rule needs public precedent. At least one of:

- a shipped knowledge-base entry exhibiting the class ([KNOWLEDGE-BASE.md](KNOWLEDGE-BASE.md)), or
- a file:line observation in a real public NEAR contract (the scan-campaign ledgers on issue #81 are the current source; quote the evidence).

"A bug I can imagine" is a proposal, not a rule. Open a rule-proposal issue and gather precedent first.

## 1. The catalog entry

Rules are declared twice, deliberately: the `CATALOG` table in `crates/nearsc/src/rules/mod.rs` is the auditable public surface (`nearsc rules list` renders it), and the `rules()` registry below it is what actually runs. A parity test keeps the two in sync. The scaffold prints the entry to paste; keep catalog order (`NS0xx` ascending).

## 2. The matcher

`crates/nearsc/src/rules/<class>.rs`. The contract:

- **Pure function over `FileContext`.** `fn check(&self, context: &FileContext) -> Vec<Finding>`. No I/O, no network, no execution, no time, no randomness; byte-stable output for the same input.
- **Parse-level evidence only.** Attributes, fn items, call shapes, comparisons - what `syn` sees. `context.abi` (see `crates/nearsc/src/abi.rs`) marks the callable surface; "any account can call this" rules report exported functions only.
- **One finding per hit.** The engine sorts (file, line, rule id); do not sort inside the matcher.
- **Say what you credit.** Each matcher's module doc states the exact shapes credited and what is deliberately not credited. Worked examples: `insecure_randomness.rs` (context-depth probing), `manifest_overflow_checks.rs` (manifest rule).

Manifest rules (`[ManifestRule]`) run once per `Cargo.toml` under the scan root; NS014 is the example. Source rules run per parsed `.rs` file.

## 3. The fixture pair (the oracle)

`tests/fixtures/nsxxx/vuln.rs` must emit exactly that rule id; `fixed.rs` must emit nothing. One behavior per pair. The vulnerable side proves the matcher fires; the fixed side proves it does not over-fire. Manifest rules use directory fixtures (see `tests/fixtures/ns014/`).

**Every relaxation ships a negative control** ([FALSE-POSITIVES.md](FALSE-POSITIVES.md) safety bar): a fixture shaped like the false positive but carrying the real bug must keep flagging. No negative control, no merge.

## 4. The per-rule test

`crates/nearsc/tests/nsxxx.rs`: the vulnerable fixture emits exactly the id (plus the catalogued severity/confidence), the fixed fixture emits nothing. See `crates/nearsc/tests/ns001.rs` for the shape. The scaffold emits this file; it stays red until the matcher is real - that is the point.

## 5. docs/RULES.md

One section per rule: status + matcher, severity + confidence + tags, detects, why it matters (with the precedent), detection, false positives (known shapes and the guards the matcher credits), refs. The scaffold prints the skeleton.

## 6. The PR

One rule per PR ([CONTRIBUTING.md](CONTRIBUTING.md)). Before opening:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -p nearsc -- scan examples/vulnerable-contract   # seeded findings unchanged
cargo run -p nearsc -- scan examples/fixed-contract        # 0 findings
```

If your change relaxes a matcher, also re-run the hardened reference (sputnik-dao-contract @ `5434a59`; expected envelope NS013 + NS003 + 4x NS014 = 6 findings) and confirm every dropped finding was individually triaged as a pure false positive with file:line evidence.

## Adding a KB entry instead

See [CONTRIBUTING.md](CONTRIBUTING.md) ("Add a KB entry") and [KNOWLEDGE-BASE.md](KNOWLEDGE-BASE.md): summarize and link, never copy third-party text wholesale; frontmatter carries source, retrieval date, and confidence.
