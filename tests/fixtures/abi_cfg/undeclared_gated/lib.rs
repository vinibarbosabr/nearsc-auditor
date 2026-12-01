/// Negative control B: `test` is not declared in `[features]`; the
/// scanner does not invent evidence. The setter stays flagged.
#[near]
impl Fixture {
    #[cfg(feature = "test")]
    pub fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }
}
