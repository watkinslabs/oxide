//! The message-filter step of a modal loop that peeks before it decides, as
//! the reference menu loop does: the front message is peeked and left queued,
//! offered to the message-filter hooks, and a message the hooks consume is
//! removed and the next one peeked. Queue access is the caller's.

/// The front message the hooks passed, still queued; `None` when the queue
/// holds nothing more. # C: O(N_consumed) calls of the three operations
pub(crate) fn peek_unfiltered<M: Copy>(mut peek: impl FnMut() -> Option<M>, mut consumed: impl FnMut(M) -> bool,
    mut remove: impl FnMut(M)) -> Option<M> {
    loop {
        let message = peek()?;
        if !consumed(message) { return Some(message); }
        remove(message);
    }
}

#[cfg(test)]
#[path = "tests/modal.rs"]
mod tests;
