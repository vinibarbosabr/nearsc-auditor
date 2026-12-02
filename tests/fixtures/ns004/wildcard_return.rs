/// Negative control for the wildcard-abort credit (issue #83, the Meta Pool
/// `is_promise_success` shape): the wildcard arm returns a value instead of
/// aborting, so the `Failed` case is indistinguishable from a successful one
/// at this site. NS004 keeps flagging.
#[near]
impl Fixture {
    pub fn is_promise_success(&self) -> bool {
        match env::promise_result(0) {
            PromiseResult::Successful(_) => true,
            _ => false,
        }
    }
}
