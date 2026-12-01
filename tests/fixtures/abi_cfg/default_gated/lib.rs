/// Negative control A: `prod` is a default feature, so a default build
/// compiles `set_epoch` in. The setter stays on the ABI and stays
/// flagged.
#[near]
impl Fixture {
    #[cfg(feature = "prod")]
    pub fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }
}
