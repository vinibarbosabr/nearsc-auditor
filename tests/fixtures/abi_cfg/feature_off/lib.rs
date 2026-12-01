/// ABI gate fixture: `set_epoch` is gated on `test`, a feature declared
/// in `[features]` and absent from `default`, so default/release builds
/// compile the method out: it is not on the callable surface and the
/// scan emits nothing (the LiNEAR `set_epoch_height` class, issue #83).
#[near]
impl Fixture {
    #[cfg(feature = "test")]
    pub fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }
}
