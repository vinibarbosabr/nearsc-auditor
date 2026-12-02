// Negative control for the `is_*` guard credit (issue #83, the Ref Finance
// shape): the helper is `is_*`-named but its body reads configuration, not
// the caller. The name alone never credits; the mutator stays flagged.
#[near]
impl Fixture {
    pub fn set_fee(&mut self, fee: u32) {
        assert!(self.is_owner(), "ERR_ONLY_OWNER");
        self.fee = fee;
    }
}

impl Fixture {
    fn is_owner(&self) -> bool {
        self.configured
    }
}
