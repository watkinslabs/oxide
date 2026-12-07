//! What a socket service returns once its request is handed to the server.
//! A request that retired before the handoff returns its final status on
//! any handle (its report is already delivered); one still held returns
//! `STATUS_PENDING` on an overlapped handle, and a synchronous handle waits
//! for it.

use super::uapi::STATUS_PENDING;
use super::Queue;

/// Outcome of handing a request off.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Handoff {
    /// Return this status now.
    Return(u32),
    /// Block until the request retires.
    Wait,
}

/// Handoff of a request whose final status is `retired` (`None` while
/// held), issued on a `synchronous` handle or not. # C: O(1)
pub const fn handoff(retired: Option<u32>, synchronous: bool) -> Handoff {
    match (retired, synchronous) {
        (Some(status), _) => Handoff::Return(status),
        (None, true) => Handoff::Wait,
        (None, false) => Handoff::Return(STATUS_PENDING),
    }
}

/// Whether a request held on `queue` is attempted before the service
/// returns. A queued connect is not: the server completes it from its poll
/// loop, so even an outcome already known (a loopback refusal) reports
/// pending first; the other queues try their I/O at once. # C: O(1)
pub const fn attempted_in_request(queue: Queue) -> bool { !matches!(queue, Queue::Connect) }

/// The retirement the handoff may report for a request on `queue`. One the
/// request did not attempt was pending when the server answered, even when
/// the poll loop retired it before the issuer looked, so its completion
/// reaches the issuer only through the status block, event and APC. # C: O(1)
pub const fn retired_at_handoff(queue: Queue, retired: Option<u32>) -> Option<u32> {
    if attempted_in_request(queue) { retired } else { None }
}
