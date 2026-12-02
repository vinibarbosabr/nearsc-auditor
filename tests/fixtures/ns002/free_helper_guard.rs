// Fixture: the Meta Pool callback shape (issue #81 target 5/8, campaign of
// 2026-12-01). The self-callback is scheduled through the `ext_self_owner`
// promise idiom and opens with the crate free helper
// `assert_callback_calling()` whose body is the exact predecessor-vs-current
// comparison (`assert_eq!(env::predecessor_account_id(),
// env::current_account_id())`, metapool/src/utils.rs:33-35). The callback
// body itself never mentions the predecessor. The manual guard is real and
// source-visible; the delegated credit reaches guard-shaped free helpers,
// and NS002 stays silent.
use near_sdk::Promise;

const CALL_TARGETS: [&str; 1] = ["pool.example.near"];

#[near]
impl MetaPool {
    pub fn distribute_stake(&mut self, sp_inx: usize, amount: u128) -> Promise {
        let account = CALL_TARGETS[0].to_string();
        Promise::new(account).then(ext_self_owner::on_staking_pool_stake_maybe_deposit(
            sp_inx,
            amount,
            true,
            &env::current_account_id(),
            NO_DEPOSIT,
            GAS_FOR_BASIC_OP,
        ))
    }

    /// the async return of distribute_stake
    pub fn on_staking_pool_stake_maybe_deposit(
        &mut self,
        sp_inx: usize,
        amount: u128,
        included_deposit: bool,
    ) -> bool {
        assert_callback_calling();

        let sp = &mut self.staking_pools[sp_inx];
        let stake_succeeded = is_promise_success();
        if stake_succeeded {
            sp.staked += amount;
        }
        stake_succeeded
    }
}

/// The Meta Pool guard: the predecessor must be the contract itself.
fn assert_callback_calling() {
    assert_eq!(env::predecessor_account_id(), env::current_account_id());
}
