// Negative control for the free-helper guard credit (issue #83, the Meta
// Pool shape): the callback delegates to a guard-sounding crate free
// helper, but this helper's body only READS the predecessor (bookkeeping),
// it never compares it against current_account_id or contract state. The
// name alone does not credit; the callback must stay flagged.
use near_sdk::Promise;

const CALL_TARGETS: [&str; 1] = ["pool.example.near"];

#[near]
impl MetaPool {
    pub fn distribute_unstake(&mut self, sp_inx: usize, amount: u128) -> Promise {
        let account = CALL_TARGETS[0].to_string();
        Promise::new(account).then(ext_self_owner::on_staking_pool_unstake(
            sp_inx,
            amount,
            &env::current_account_id(),
            NO_DEPOSIT,
            GAS_FOR_BASIC_OP,
        ))
    }

    /// the async return of distribute_unstake
    pub fn on_staking_pool_unstake(&mut self, sp_inx: usize, amount: U128String) -> bool {
        assert_callback_caller();

        self.staking_pools[sp_inx].staked += amount.0;
        true
    }
}

/// Bookkeeping only: reads the predecessor, never compares it.
fn assert_callback_caller() {
    let caller = env::predecessor_account_id();
    log(caller);
}
