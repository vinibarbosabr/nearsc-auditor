/// Negative control A (issue #83): same routing shape, but the helper
/// pays the account chosen by the method parameter, not the
/// predecessor. The payout is not predecessor-bound; NS012 must keep
/// flagging the caller.
#[near]
impl Fixture {
    pub fn withdraw_all_to(&mut self, account_id: AccountId, amount: Balance) {
        self.internal_withdraw_to(&account_id, amount);
    }
}

impl Fixture {
    fn internal_withdraw_to(&mut self, account_id: &AccountId, amount: Balance) {
        let mut account = self.internal_get_account(account_id);
        require!(account.unstaked >= amount, "ERR_NO_ENOUGH_UNSTAKED");
        account.unstaked -= amount;
        self.accounts.insert(account_id, &account);

        Promise::new(account_id.clone()).transfer(amount);
    }

    fn internal_get_account(&self, account_id: &AccountId) -> Account {
        self.accounts.get(account_id).unwrap_or_default()
    }
}
