//! CTRLQ admission outcome and the process-context wait on a full ring.

/// Outcome of one admission attempt, decided under the ring lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Admission {
    Queued,
    /// The ring had no room for the whole batch at that instant.
    Full,
    /// Never admissible on this queue, or its worker could not be scheduled.
    Refused,
}

/// Admit a batch, parking while the ring is full (a virtqueue producer
/// waiting for free descriptors). Fullness is the outcome of the locked
/// attempt itself: a drain racing the attempt is never read as a refusal.
/// False only when cancelled or refused. # Sleeps: y # C: O(attempts)
pub(super) fn admit_waiting(cancelled: impl Fn() -> bool, mut admit: impl FnMut() -> Admission,
    mut park: impl FnMut()) -> bool {
    loop {
        if cancelled() { return false; }
        match admit() {
            Admission::Queued => return true,
            Admission::Refused => return false,
            Admission::Full => park(),
        }
    }
}
