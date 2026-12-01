/// Fixture: the LiNEAR `withdraw_all` shape (issue #83). The payout is
/// routed to the caller's own account through a same-crate helper that
/// binds `env::predecessor_account_id()` and transfers to that binding.
/// Not a privileged move; NS012 stays silent.
#[near]
impl Fixture {
    /// Withdraws the entire unstaked balance from the predecessor account.
    pub fn withdraw_all(&mut self) {
        let account_id = env::predecessor_account_id();
        let account = self.internal_get_account(&account_id);
        self.internal_withdraw(account.unstaked);
    }
}

impl Fixture {
    fn internal_get_account(&self, account_id: &AccountId) -> Account {
        self.accounts.get(account_id).unwrap_or_default()
    }

    fn internal_withdraw(&mut self, amount: Balance) {
        require!(amount > 0, "ERR_NON_POSITIVE_WITHDRAWAL_AMOUNT");

        let account_id = env::predecessor_account_id();
        let mut account = self.internal_get_account(&account_id);
        require!(
            account.unstaked >= amount,
            "ERR_NO_ENOUGH_UNSTAKED_BALANCE_TO_WITHDRAW"
        );
        account.unstaked -= amount;
        self.accounts.insert(&account_id, &account);

        Promise::new(account_id).transfer(amount);
    }
}
