# Rules

> **Status:** v0.2.0-draft catalog (updated 2026-11-23). All 14 matchers are shipped and registered (13 source rules + NS014 manifest rule); `nearsc rules list` / `nearsc rules show <id>` render the catalog from the binary, and the catalog/matcher parity test keeps the table in sync. Every rule ships with a vulnerable and a patched fixture; the fixture pair is the test oracle. The `refs` a finding carries come from the matcher module; `Refs` lists below may add reading links.

Severity scale: **critical** (direct loss of funds or full takeover), **high** (exploitable with realistic preconditions), **medium** (griefing, stuck funds, broken invariants), **low** (hardening), **info** (review hint). Confidence: **spec** (standard or documented semantics), **heuristic** (pattern-based, needs review).

**ABI gate (v0.1.1).** Rules that reason about what an arbitrary account can do — NS006, NS007, NS008, NS012, NS013 — report functions on the *callable surface* only: `pub` methods of `#[near]`/`#[near_bindgen]` impl blocks and methods of `#[near]` trait impls (inherited publicity), plus free functions exported raw through `#[no_mangle]` (any spelling, `#[unsafe(no_mangle)]` and `#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]` included). `pub(crate)`, private, non-`#[near]` impls, free helpers, and `#[cfg(test)]` modules are internal: no attacker can name them, so flagging them there is definitionally a false positive. Items gated `#[cfg(feature = "X")]` are internal the same way when `X` is declared in the crate manifest's `[features]` table and absent from its `default` features: a default or release build (no `--features`) compiles them out (the LiNEAR `set_epoch_height` class, issue #83, v0.2.0). Conservative defaults: no parsed manifest, no `[features]` table, an undeclared feature, a compound gate, or a single-file scan keeps the item on the callable surface. This was measured on the `sputnik-dao-contract` snapshot (exhaustively audited): the gate plus the rule fixes below drop the repo-wide scan from 29 findings at v0.1.0 to 2 at v0.1.2 — one real balance-drain finding and one deliberately kept review hint — while recall went up, not down. The campaign is recorded in [FALSE-POSITIVES.md](FALSE-POSITIVES.md); the final envelope is detailed in the [verified-hardened reference](#verified-hardened-reference-sputnik-dao-contract) below. Internal-helper bugs surface when the exported wrapper shares the shape; the cross-function call graph that routes them explicitly is v0.2 dataflow. The shared index is `crates/nearsc/src/abi.rs`; the text renderer prints a per-scan disclaimer for heuristic-confidence findings, and `--min-confidence spec` filters them out for a spec-only pass. How false positives are classified, disclosed, and safely fixed is codified in [FALSE-POSITIVES.md](FALSE-POSITIVES.md); the per-rule notes below are its evidence base.

Machine-readable metadata is the `CATALOG` table in `crates/nearsc/src/rules/mod.rs` (shipped; the earlier plan for a `rules/<ID>.toml` layer was dropped, see [DESIGN-DECISIONS.md](DESIGN-DECISIONS.md) D-006). This page is the prose reference for detection notes and fix guidance; `nearsc rules list` / `nearsc rules show <id>` render the catalog from the binary, and the catalog/matcher parity test in the same file keeps the table in sync with the registered matchers.

---

## NS001: one-yocto-missing-on-transfer

- **Status:** shipped · **Matcher:** `one_yocto_missing`
- **Severity:** high · **Confidence:** spec · **Tags:** nep-141, nep-171, authorization
- **Detects:** implementations of `ft_transfer`, `ft_transfer_call`, `nft_transfer`, `nft_transfer_call` that do not enforce a 1-yoctoNEAR attached deposit (`assert_one_yocto()` or an equivalent check).
- **Why it matters:** the NEP-141/171 transfer methods are specified to require exactly 1 yoctoNEAR so the call must be authorized with a full-access key. A function-call access key cannot attach a deposit, so the check prevents key-scoped abuse. Omitting it is a spec violation and a real authorization gap.
- **Detection:** find trait impl methods with those names; check the body for `assert_one_yocto`, `attached_deposit() == 1`, or a shared helper call. A pure-delegation wrapper (`self.<token>.ft_transfer(...)` as the only body statement, field named like a standards token state) counts as guarded: the near-contract-standards implementation asserts the deposit internally.

```rust
// vulnerable: any function-call key can move tokens
pub fn ft_transfer(&mut self, receiver_id: AccountId, amount: U128, memo: Option<String>) {
    self.internal_transfer(&env::predecessor_account_id(), &receiver_id, amount.0);
}
```

```rust
// fixed
pub fn ft_transfer(&mut self, receiver_id: AccountId, amount: U128, memo: Option<String>) {
    assert_one_yocto();
    self.internal_transfer(&env::predecessor_account_id(), &receiver_id, amount.0);
}
```

- **False positives:** wrappers that call a helper which asserts the deposit; the matcher follows one level of local helper calls. **Recognized guards:** `assert_one_yocto` (call or macro), an `attached_deposit` comparison against the literal `1` or a `from_yoctonear(1)`-style call (as a bare comparison, inside `assert!`/`assert_eq!`/`require!`, or as the condition of an `if` statement), a same-file helper that performs one of those, or a pure delegation to a standards token state (`self.token.ft_transfer(...)`, single-statement body). 1-yocto comparisons inside `assert!`/`assert_eq!`/`require!` are recognized token-wise; a zero-yocto comparison (`!= from_yoctonear(0)`) is **not** a guard.
- **Refs:** [NEP-141 core](https://nomicon.io/Standards/Tokens/FungibleToken/Core), [NEP-171 core](https://nomicon.io/Standards/Tokens/NonFungibleToken/Core), [NEAR access keys](https://docs.near.org/protocol/accounts-contracts/access-keys)

---

## NS002: callback-not-private

- **Status:** shipped · **Matcher:** `callback_not_private`
- **Severity:** high · **Confidence:** spec · **Tags:** async, callbacks, access-control
- **Detects:** a function used as a `.then()` callback, or annotated `#[callback]`/`#[callback_result]`/`#[callback_unwrap]`/`#[callback_vec]`, that is not annotated `#[private]` and has no recognized manual guard.
- **Why it matters:** any account can call a public method. Without `#[private]` (which asserts `predecessor == current_account_id`), an attacker can invoke the callback directly and fake a successful cross-contract result, corrupting state or releasing funds.
- **Detection:** collect callback names from `.then(...)` call sites and `#[callback*]` attributes **in the same file**; resolve against functions defined in that file; pass when the function has `#[private]`, mentions both `predecessor_account_id` and `current_account_id` in its body, an owner-style guard (predecessor compared against contract state), or invokes an `assert_self`-style macro. Cross-file callback resolution is on the v0.2 roadmap.

```rust
// vulnerable
pub fn on_withdraw(&mut self, amount: U128) {
    self.internal_release(amount.0); // attacker can call this directly
}
```

```rust
// fixed
#[private]
pub fn on_withdraw(&mut self, amount: U128) {
    self.internal_release(amount.0);
}
```

- **False positives:** a callback whose guard lives behind a helper or a macro that does not name both account-id calls in its tokens is still flagged. The matcher recognizes `#[private]`, manual `predecessor_account_id` + `current_account_id` checks, and `assert_self`-style macros; it does not expand other macros. A guard spelled as a crate free function (`assert_callback_calling()`, the Meta Pool `utils.rs:33-35` shape, issue #83 target 5/8) is credited the same way: the body's bare call to a guard-indexed free helper counts as a manual guard.
- **Refs:** [NEAR access keys](https://docs.near.org/protocol/accounts-contracts/access-keys), [near-sdk-rs](https://github.com/near/near-sdk-rs)

---

## NS003: callback-panic-risk

- **Status:** shipped · **Matcher:** `callback_panic`
- **Severity:** medium · **Confidence:** heuristic · **Tags:** async, callbacks, robustness
- **Detects:** `unwrap()`, `expect()`, `panic!`, or unchecked slice indexing inside `#[private]` callback functions.
- **Why it matters:** a panic in a callback aborts the receipt. Funds and state can be left in a half-updated condition, and retries are not automatic. Callbacks should handle failure explicitly and stay panic-free.
- **Detection:** AST walk of callback bodies for the listed expressions.
- **False positives:** `unwrap` on values proven infallible in the same scope; the rule reports as medium and the message asks for review.

```rust
#[private]
pub fn on_swap(&mut self) {
    let result = env::promise_result(0);
    let amount: u128 = result.unwrap().try_into().unwrap(); // panics on failure
    self.balance += amount;
}
```

```rust
#[private]
pub fn on_swap(&mut self) {
    if let PromiseResult::Successful(data) = env::promise_result(0) {
        if let Ok(amount) = serde_json::from_slice::<U128>(&data) {
            self.balance += amount.0;
        }
    }
}
```

- **Refs:** [near-sdk-rs](https://github.com/near/near-sdk-rs), [NEAR docs](https://docs.near.org/)

---

## NS004: unchecked-promise-result

- **Status:** shipped · **Matcher:** `unchecked_promise_result`
- **Severity:** high · **Confidence:** heuristic · **Tags:** async, promises
- **Detects:** functions that consume a promise result (call `env::promise_result` or name `PromiseResult`) without a `PromiseResult::Failed` match or `if let ... Failed` arm.
- **Amended scope (2026-11-10):** `#[callback*]`-deserialized parameters are **not** flagged. The near-sdk macros unwrap and panic on failure by design; that is documented semantics, not a finding, and flagging it would mark idiomatic code. Review callbacks that rely on the macro behavior where a silent failure corrupts state.
- **Why it matters:** cross-contract calls fail. Code that assumes success updates state on a lie; code that panics on failure can brick flows. Both are common and both are detectable.
- **Detection:** functions whose bodies call `env::promise_result` or mention `PromiseResult` without a `Failed` arm in a `match` or `if let`. A `let ... else` binding on a `PromiseResult` counts as failure handling when the else-branch aborts (`panic!`, `env::panic_str`, `abort`): the let-else else-block must diverge, so state never advances on a failed result. This is the sputnikdao2 `update` shape (`let PromiseResult::Successful(data) = env::promise_result(0) else { env::panic_str("ERR_NO_RESULT") }`), which v0.1 flagged and v0.1.1 credits. A wildcard match arm whose body aborts (`_ => env::panic(..)` / `_ => panic!(..)`, the Ref Finance `update_token_rate_callback` shape, issue #83 target 6/8) counts as failure handling the same way: the abort means no state advances on `PromiseResult::Failed`.

```rust
#[private]
#[callback]
pub fn on_payout(&mut self) {
    let amount = env::promise_result(0); // #[callback] already panics on failure
    self.paid = true;
}
```

```rust
#[private]
pub fn on_payout(&mut self) {
    match env::promise_result(0) {
        PromiseResult::Successful(_) => self.paid = true,
        PromiseResult::Failed => self.failed = true,
        _ => {}
    }
}
```

- **False positives:** callbacks that intentionally abort on failure by design, documented as such. A wildcard arm that returns a value instead of aborting (the Meta Pool `is_promise_success` shape) is not credited and stays flagged.
- **Refs:** [near-sdk-rs promises](https://github.com/near/near-sdk-rs)

---

## NS005: init-ignore-state-unguarded

- **Status:** shipped · **Matcher:** `init_ignore_state`
- **Severity:** critical · **Confidence:** heuristic · **Tags:** init, migrate, access-control
- **Detects:** `#[init(ignore_state)]` functions or migrate-style functions that do not assert the predecessor is the owner or the contract itself.
- **Why it matters:** `#[init(ignore_state)]` skips the "state must not exist" check. A public migrate method without access control lets any account overwrite contract state.
- **Detection:** attribute scan plus body check for predecessor assertions.

```rust
// vulnerable: anyone can reinitialize
#[init(ignore_state)]
pub fn migrate() -> Self {
    let old: OldState = env::state_read().unwrap();
    Self::from(old)
}
```

```rust
// fixed
#[init(ignore_state)]
pub fn migrate() -> Self {
    assert_eq!(env::predecessor_account_id(), env::current_account_id());
    let old: OldState = env::state_read().unwrap();
    Self::from(old)
}
```

- **Refs:** [near-sdk-rs](https://github.com/near/near-sdk-rs), [NEAR docs](https://docs.near.org/)

---

## NS006: upgrade-path-unguarded

- **Status:** shipped · **Matcher:** `upgrade_path`
- **Severity:** critical · **Confidence:** heuristic · **Tags:** upgrade, access-control
- **Detects:** direct `state_write` / `env::state_write` calls, or migrate deserialization patterns, reachable from an exported (ABI) function without an owner or self check.
- **Why it matters:** state writes bypass the normal storage model and are the last step of an upgrade. If an attacker can reach one, they own the contract.
- **Detection:** call-site scan for state write APIs; walk up to the enclosing public function; check for predecessor/owner assertions. **v0.1.1 scope:** direct `state_write` call sites in exported (ABI) functions only, with three exemptions: `#[private]`, a manual guard (predecessor/current, owner-field comparison), and deposit-funded writes — a body that charges the caller for the storage it writes (`attached_deposit`, `storage_byte_cost`, `storage_usage`, ... markers) is contract-managed storage, not a takeover primitive (the sputnikdao2 `store_blob` shape). Migrate-deserialization reachability lands with dataflow analysis in v0.2.
- **Refs:** [near-sdk-rs](https://github.com/near/near-sdk-rs)

---

## NS007: unbounded-iteration

- **Status:** shipped · **Matcher:** `unbounded_iteration`
- **Severity:** medium · **Confidence:** heuristic · **Tags:** gas, griefing
- **Detects:** `for` loops over `self`-rooted collection fields in public methods (direct, borrowed, or via `.iter()`/`.into_iter()`/`.keys()`/`.values()`/`.iter_from()`/`.drain()`) where the collection can grow from user input, without pagination bounds.
- **Why it matters:** NEAR gas is finite per receipt. An unbounded loop that grows with users eventually makes the method uncallable, locking funds or governance actions.
- **Detection:** AST walk of `for` loops in exported (ABI), non-`#[init]`, non-`#[private]` methods (see the ABI gate note at the top). v0.1 scope: the iterable must be rooted at `self` (`self.field`, `&self.field`, `self.field.iter()`, chains of such calls) so the reported loop is over state callers can grow; loops over function-local collections are not flagged. A bounded window (`.skip(offset).take(limit)`) removes the finding, as does manual `break` bounding.
- **False positives:** a self-collection whose growth is capped by ingestion limits elsewhere; the message asks for pagination evidence before you dismiss it.
- **Refs:** [NEAR docs](https://docs.near.org/)

---

## NS008: storage-griefing

- **Status:** shipped · **Matcher:** `storage_griefing`
- **Severity:** medium · **Confidence:** heuristic · **Tags:** storage, griefing
- **Detects:** `insert`/`set`/`insert_id`/`insert_checked` calls rooted at `self` collections in exported (ABI), non-`#[payable]` methods whose body never mentions `attached_deposit` or a storage-management check.
- **Why it matters:** storage costs NEAR. A method that stores attacker-controlled data for free lets an attacker drain the contract's balance through storage stake.
- **Detection:** AST scan for collection writes rooted at `self` (LookupMap, UnorderedMap, TreeMap, Vector, LookupSet method shapes) inside exported methods. Exemptions: `#[private]` callbacks, `#[init]`, `#[payable]` (deposit accompanies every call), a caller-actor guard (`body_has_guard`: predecessor checked against the contract or a trusted state field — the sputnikdao2 `delegate`/`undelegate` shape), and bodies mentioning `attached_deposit`, `storage_usage`, `storage_min_balance`, `unregister`, `storage_byte_cost`, or `required_deposit` (token-based scan, macro groups included). Writes to function-local maps are never flagged: only persistent `self.` state is contract storage.
- **False positives:** collections whose growth is self-funded by an internal accounting elsewhere; the message asks for the deposit path before you dismiss it.
- **Refs:** [NEAR docs](https://docs.near.org/)

---

## NS009: insecure-randomness

- **Status:** shipped · **Matcher:** `insecure_randomness`
- **Severity:** medium · **Confidence:** heuristic · **Tags:** randomness
- **Detects:** entropy derived from `block_index` or `block_timestamp` inside a hash-shaped call (`sha256`, `keccak`, `hash*`) or a `%`-modulo selection.
- **Why it matters:** block data is predictable or influenceable. Lotteries, NFT minting, and shuffles built on it are exploitable.
- **Detection:** value-flow-by-shape: the probe tracks whether expression context is "inside a hash call" or "inside a `%` expression"; a predictable call (`block_index`, `block_timestamp`) encountered there is the finding (reported at the call site). Timestamp comparisons for deadlines/bookkeeping pass. Commit-reveal (hashing a revealed secret) is the fixed shape and hashes of caller secrets pass.
- **False positives:** modulo arithmetic on user-sized counters that never sees block data; hash uses where the hashed input is a secret, not environment data.
- **Refs:** [NEAR randomness](https://docs.near.org/smart-contracts/security/random)

---

## NS010: arbitrary-promise-target

- **Status:** shipped · **Matcher:** `arbitrary_promise_target`
- **Severity:** high · **Confidence:** heuristic · **Tags:** promises, access-control
- **Detects:** `Promise::new(<param>)` where the target is a method parameter (or a `let`-bound alias of one), without an allowlist check.
- **Why it matters:** an attacker-controlled promise target lets a caller make the contract call arbitrary contracts, often combined with attached funds.
- **Detection:** the walk collects `Promise::new` call sites (2-segment paths, macro shapes included) and checks the argument against the method's parameter names (plus `let`-bound aliases). Recognized release valves: a body mention of `allowlist`/`allowed`/`contains` (token scan, macro groups included) or a full owner guard (`body_has_guard`, owner-style comparisons included). Literal targets, `env::current_account_id()`, and state-derived fields pass because they are not parameters.
- **False positives:** escrows and routers whose entire purpose is to pay caller-specified accounts with caller-supplied funds; NEP-141 `ft_transfer`-style methods that move only the earned balance: pair the flag with the authorization facts before you dismiss it.
- **Refs:** [NEAR docs](https://docs.near.org/smart-contracts/anatomy/actions)

---

## NS011: deposit-refund-missing

- **Status:** shipped · **Matcher:** `deposit_refund_missing`
- **Severity:** low · **Confidence:** heuristic · **Tags:** deposits, refunds
- **Detects:** `#[payable]` exported (ABI) functions whose body takes a non-panicking early exit (`return`-shaped) with no refund-shaped mention (`refund`, `transfer`).
- **Why it matters:** a panicking receipt is atomic — the attached deposit auto-returns to the caller — so `assert!`/`require!`/`panic!`/`expect` aborts can never strand funds. What strands a deposit is an early `return` (or a no-op branch that falls through) without refunding: the NEAR sits in the contract with no accounting entry. **Amended 2026-11-12:** v0.1 flagged abort shapes and produced four false positives on sputnikdao2 (`bounty_claim`, `bounty_done`, `register_delegation`, `add_proposal` — all panic-gated, all bond-accounted). The matcher now encodes the documented semantics: panics exempt, early returns flagged.
- **Detection:** `#[payable]` gate + ABI gate, then a `return`-expression probe (any depth) and a refund-marker token scan (`refund`, `transfer`) over the same body. A body without an early return cannot strand a deposit mid-flow and passes.
- **False positives:** methods that intentionally keep the deposit on failure by design (e.g. registration fees); the message asks for the refund path or the documented intent.
- **Refs:** [Refund NEAR tokens (NEAR docs)](https://docs.near.org/smart-contracts/security/cross-contract-calls/refunds.md), [Transfers and actions (NEAR docs)](https://docs.near.org/smart-contracts/anatomy/actions)

---

## NS012: privileged-setter-unguarded

- **Status:** shipped · **Matcher:** `privileged_setter`
- **Severity:** medium · **Confidence:** heuristic · **Tags:** access-control
- **Detects:** exported (ABI) methods named `set_*`, `update_*`, `pause_*`, `unpause_*`, `withdraw_*`, `admin_*` without a predecessor assertion or owner macro.
- **Why it matters:** naming conventions reveal intent. A setter without a guard is either a bug or a missing macro; either way it deserves review.
- **Detection:** name-prefix scan plus body check: `#[private]`, a manual `predecessor_account_id` + `current_account_id` guard, an `assert_self`-style macro, or an owner-style guard (the predecessor compared against contract state: a `self.` field, a `self.get_owner()`-style getter call, or a local bound from one — the `assert_eq!(env::predecessor_account_id(), self.owner)` shape the fix message itself recommends). A same-file guard helper call (`self.assert_owner()`) is credited when the helper's own body performs the predecessor-vs-state check and its name is guard-shaped (`assert_*`/`require_*`/`ensure_*`/`check_*`/`only_*`); a non-guard-named helper never clears the caller. Exported (ABI) functions only: `Policy::update_*`-style plain-impl methods and `pub(crate)` helpers are not caller-reachable and are skipped (the ABI gate note at the top). Bodies calling `state_write` are skipped here and reported by NS006 instead: one access-control bug, one rule. A `withdraw_*` payout routed to the caller's own account is not a privileged move and is credited: the flagged body itself, or a same-crate helper it calls, binds `env::predecessor_account_id()` to a local and transfers to that binding (`Promise::new(account_id).transfer(..)`); the crate payout index carries the helper names (conservative: a name is indexed only when every same-named function of the crate passes the payout probe).
- **False positives:** intentional public configuration methods; the rule is medium and the message asks for review. `withdraw_*` self-custody payouts (predecessor-bound target and amount, directly or through a same-crate helper) are credited since v0.2.0 (the LiNEAR `withdraw_all` class, issue #83); a `withdraw_*` paying a method parameter or a state field stays flagged. The payout credit also reaches a helper chain that re-reads the predecessor at the transfer site (`Promise::new(env::predecessor_account_id()).transfer(..)`, the Meta Pool `native_transfer_to_predecessor` shape): the flagged body may pass only the amount while a same-crate chain re-reads the predecessor for both the account lookup and the transfer target (issue #83, target 5/8). An `is_*`-named helper whose body is the predecessor-vs-state comparison (`is_owner_or_guardians`, the Ref Finance `owner.rs:268-271` shape, issue #83 target 6/8) is credited through a separate crate `is_*` guard index; a bare `self.is_owner()` call is never credited unless that helper's own chain is sound.
- **Refs:** [NEAR access keys](https://docs.near.org/protocol/accounts-contracts/access-keys)

---

## NS013: balance-drain-transfer

- **Status:** shipped · **Matcher:** `balance_drain`
- **Severity:** high · **Confidence:** heuristic · **Tags:** funds-drain, refunds, nep-145
- **Detects:** exported payout methods (`storage_withdraw`, `withdraw`) whose body transfers an amount derived from recorded state (`storage_available`, `*_balance`, `near_amount`-shaped readouts) without reducing the recorded balance in the same method: no collection re-book (`insert`/`save_user`/`remove`/`unregister`/`swap_remove`/`set` token), no direct `self`-collection write, no subtraction on a `self` field.
- **Why it matters:** a payout that does not draw down the ledger it draws from is repeatable — the same credit can be withdrawn on every call until the contract's NEAR balance is exhausted, and any later accounting that refunds the recorded balance pays it twice. Real-world precedent: sputnik-dao-contract issue #239 (`storage_withdraw` never decremented `user.near_amount`).
- **Detection:** endpoint-name gate + ABI gate + `#[private]` exclusion, then a body probe: a `Promise::new(...).transfer(...)` payout plus a balance-shaped readout with none of the decrement shapes above. Body-level `env::state_write` also clears the rule (whole-state rewrite re-books the ledger).
- **False positives:** payout endpoints that legitimately keep the recorded balance (interest-bearing shares, escrow releases driven by other state); the rule is heuristic and the message asks to verify the ledger draw-down. The class needs dataflow (amount ↔ state field binding) for a precise verdict; that is v0.2.
- **Refs:** [sputnik-dao-contract issue #239](https://github.com/near-daos/sputnik-dao-contract/issues/239), [NEP-145 storage management](https://nomicon.io/Standards/Tokens/FungibleToken/Storage)

---

## NS014: release-profile-overflow-checks

- **Status:** shipped · **Matcher:** `manifest_overflow_checks` (manifest rule)
- **Severity:** medium · **Confidence:** heuristic · **Tags:** manifest, build-config, arithmetic
- **Detects:** any `Cargo.toml` manifest whose `[profile.release]` is missing or whose `overflow-checks` is not exactly `true`. rustc's release profile defaults to `overflow-checks = false`, so unpinned release builds wrap silently.
- **Why it matters:** wrapping arithmetic on amounts, shares, fees, and supply is silent corruption, not a panic (Potlock GUV-5: "No Runtime Overflow Checks Applied", medium). Checked-math hygiene is the fix; the manifest pin is the seatbelt.
- **Detection:** the engine collects every `Cargo.toml` under the scan root and parses it as data; manifest rules run once per manifest. A member manifest inheriting the pin from a workspace root still reports: the inheritance is invisible to the scanner, and an unpinned member is exactly where the pin gets lost in standalone builds.
- **False positives:** manifests of non-contract tooling inside the scan root (test utilities, SDK sources) still report; triage per manifest. Workspaces that build with a profile other than release are out of the rule's claim.
- **Refs:** [Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html)

---

## Finding shape

Real output from `cargo run -p nearsc -- scan examples/vulnerable-contract --format json` (2026-11-12):

```json
{
  "rule_id": "NS002",
  "title": "Callback not marked #[private]",
  "severity": "high",
  "confidence": "spec",
  "file": "src/lib.rs",
  "line": 87,
  "column": 12,
  "snippet": "pub fn on_deposit_complete(&mut self, amount: u128) {",
  "message": "callback `on_deposit_complete` can be invoked by any account; add #[private] or assert predecessor == current_account_id",
  "refs": [
    "https://docs.near.org/smart-contracts/security/cross-contract-calls/callbacks.md"
  ]
}
```

The full envelope (still 12 findings for the example, since NS013 targets the payout class and the example has no storage_withdraw) plus the header fields; see the scan envelope paragraph below.
Scan envelope: `tool`, `version`, `target`, `summary` (counts per severity), `findings`, `parse_errors`. No `generated_at`: findings and the envelope are byte-stable for the same input (determinism contract). `generated_at` is not planned to return inside findings; if an envelope-level timestamp is ever added it will be CLI-layer only, opt-in.

## Verified-hardened reference (sputnik-dao-contract)

The scanner's false-positive posture is measured against the `sputnik-dao-contract` snapshot (`5434a59`: sputnikdao2, factory2, staking, test-token — the NEAR DAO contracts, exhaustively audited). Baseline (v0.1.0): 29 findings, of which 25 were false-positive class and 3 partial true positives. After the ABI gate and the rule fixes above, v0.1.2 reports 2 findings, with recall strictly higher than where the campaign started:

- **NS013 `storage_withdraw`** (`sputnik-staking/src/storage_impl.rs:50`) — a real finding the baseline rule set did not catch: the payout transfers an amount derived from recorded state and never reduces the ledger it draws from (the issue #239 drain class). This is the positive side of the campaign: the class the auditors found by hand is now a rule.
- **NS003 `on_proposal_callback`** (`sputnikdao2/src/proposals.rs:707`) — `.expect("ERR_NO_PROPOSAL")` in a `#[private]` self-scheduled callback. The proposal exists by construction, except under a theoretical remove-mid-flight race that auditors accepted. Kept deliberately: this is the "noise with a clear disclaimer" class.

Rule-to-fix mapping measured on that scan: NS012 lost 4 (ABI gate on `update_action_log`/`Policy::update_*`/`Proposal::update_votes`), NS008 lost 5 (ABI gate on `internal_*` + owner-guard credit on `delegate`/`undelegate`), NS011 lost 4 (panic auto-refund semantics), NS006 lost 1 (deposit-funded `store_blob`), NS007 lost 1 (internal `get_user_roles`), NS004 lost 1 (let-else abort in `update`).

## Adding a rule

See [CONTRIBUTING.md](CONTRIBUTING.md) and [RULE-AUTHORING.md](RULE-AUTHORING.md); `nearsc rules new <NSxxx> --out .` scaffolds the set. Rules without a fixture pair and a `fixed` snippet are not accepted.
