/// Negative control B (issue #83): the payout targets a state field
/// (`self.treasury`), not the caller's own account. Privileged funds
/// move without a guard; NS012 must keep flagging.
#[near]
impl Fixture {
    pub fn withdraw_fees(&mut self) {
        let fees = self.pending_fees;
        self.pending_fees = 0;
        Promise::new(self.treasury.clone()).transfer(fees);
    }
}
