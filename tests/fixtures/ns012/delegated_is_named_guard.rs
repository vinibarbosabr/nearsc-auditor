// Fixture: the Ref Finance owner-guard shape (issue #81 target 6/8,
// campaign of 2026-12-01). The mutator delegates to the same-file
// `is_owner_or_guardians` helper whose body is the predecessor-vs-state
// check (predecessor == owner or predecessor in the guardians set,
// ref-exchange/src/owner.rs:268-271). The helper is named `is_*`, outside
// the guard-prefix index; the credit flows through the crate `is_*` guard
// index instead. NS012 stays silent.
#[near]
impl Fixture {
    pub fn withdraw_owner_token(&mut self, token_id: String, amount: u128) -> Promise {
        assert_one_yocto();
        assert!(self.is_owner_or_guardians(), "ERR_NOT_ALLOWED");
        let owner_id = self.owner_id.clone();
        self.internal_send_tokens(&owner_id, &token_id, amount)
    }
}

impl Fixture {
    fn is_owner_or_guardians(&self) -> bool {
        env::predecessor_account_id() == self.owner_id
            || self.guardians.contains(&env::predecessor_account_id())
    }

    fn internal_send_tokens(&self, receiver: &String, token_id: &str, amount: u128) -> Promise {
        Promise::new(receiver.clone()).transfer(amount)
    }
}
