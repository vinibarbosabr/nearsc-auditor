/// Fixture: the Meta Pool withdraw shape (issue #81 target 5/8, campaign of
/// 2026-12-01). The flagged body binds only the account lookup to the
/// predecessor and passes the amount; the helper chain re-reads
/// `env::predecessor_account_id()` inside its transfer expression
/// (`native_transfer_to_predecessor`, metapool/src/internal.rs:102-106).
/// Not a privileged move: the payout is the caller's own account by
/// re-read, and NS012 must stay silent.
#[near]
impl Fixture {
    pub fn withdraw_all(&mut self) -> Promise {
        let account = self.internal_get_account(&env::predecessor_account_id());
        self.internal_withdraw_use_unstaked(account.unstaked)
    }
}

impl Fixture {
    fn internal_withdraw_use_unstaked(&mut self, requested_amount: u128) -> Promise {
        self.inner_withdraw(requested_amount)
    }

    fn inner_withdraw(&mut self, requested_amount: u128) -> Promise {
        let account_id = env::predecessor_account_id();
        let mut account = self.internal_get_account(&account_id);
        let amount = account.take_from_available(requested_amount);
        self.internal_update_account(&account_id, &account);
        self.native_transfer_to_predecessor(amount)
    }

    fn native_transfer_to_predecessor(&mut self, amount: u128) -> Promise {
        self.contract_account_balance -= amount;
        Promise::new(env::predecessor_account_id()).transfer(amount)
    }

    fn take_from_available(&mut self, requested: u128) -> u128 {
        requested
    }

    fn internal_update_account(&mut self, account_id: &String, account: &Account) {}
}
