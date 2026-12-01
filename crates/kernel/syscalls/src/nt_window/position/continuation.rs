//! The scroll-bar frame seam's view of a position: a BOOL as an outcome.
//! A position never suspends, so `Pending` and the continuation are the
//! scroll owner's own suspension vocabulary, never produced here.
// `Pending` and the continuation are read only by the scroll owner, which
// still carries its own suspension until its callers are synchronous.
#[allow(dead_code)]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Outcome {Complete(bool),Failed,Pending}
#[allow(dead_code)]
#[derive(Clone,Copy)]
pub(crate) struct Continuation {pub token:u64,pub resume:fn(u64,Outcome)->u64}
/// Decode the position BOOL, never a WndProc LRESULT. # C: O(1)
pub(crate) fn outcome(result:u64)->Outcome{match result{1=>Outcome::Complete(true),_=>Outcome::Failed}}
#[cfg(test)]
#[path="../tests/position_continuation.rs"]mod tests;
