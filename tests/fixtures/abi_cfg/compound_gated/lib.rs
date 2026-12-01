/// Negative control C: a compound gate is not a plain feature gate; the
/// conservative default keeps the item on the ABI. Stays flagged.
#[near]
impl Fixture {
    #[cfg(all(feature = "test", target_arch = "wasm32"))]
    pub fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }
}
