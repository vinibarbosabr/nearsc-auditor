/// Negative control for the predecessor re-read payout credit (issue #83,
/// Meta Pool shape): the helper chain re-reads the predecessor for the
/// account lookup, but the transfer itself targets a state field
/// (`self.treasury`), not the re-read predecessor. The payout is not the
/// caller's own account; NS012 must keep flagging.
#[near]
impl Fixture {
    pub fn withdraw_all_to_treasury(&mut self) -> Promise {
        let account = self.internal_get_account(&env::predecessor_account_id());
        self.internal_withdraw(account.unstaked)
    }
}

impl Fixture {
    fn internal_withdraw(&mut self, amount: u128) -> Promise {
        let account_id = env::predecessor_account_id();
        let mut account = self.internal_get_account(&account_id);
        account.available -= amount;
        self.internal_update_account(&account_id, &account);
        Promise::new(self.treasury.clone()).transfer(amount)
    }

    fn internal_update_account(&mut self, account_id: &String, account: &Account) {}
}
