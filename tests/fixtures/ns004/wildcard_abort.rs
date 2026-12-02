/// Fixture: the Ref Finance resolver shape (issue #81 target 6/8, campaign
/// of 2026-12-01). The callback matches `env::promise_result(0)` with a
/// wildcard arm whose body aborts (`_ => env::panic(b"ERR_CROSS_CALL_FAILED")`,
/// ref-exchange/src/lib.rs:434-437), so no state can advance on
/// `PromiseResult::Failed`. NS004 stays silent on this fixture.
#[near]
impl Fixture {
    #[private]
    pub fn update_token_rate_callback(&mut self, token_id: String) -> String {
        let cross_call_result = match env::promise_result(0) {
            PromiseResult::Successful(result) => result,
            _ => env::panic(b"ERR_CROSS_CALL_FAILED"),
        };
        self.rate = cross_call_result;
        self.rate.clone()
    }
}
