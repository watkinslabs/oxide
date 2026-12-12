//! Wait-slot arithmetic and result encoding for `MsgWaitForMultipleObjectsEx`
//! and `WaitMessage`. Queue-status classification belongs to the queue owner.

/// Wait for an already-available message rather than only for a new one.
pub(crate) const MWMO_INPUTAVAILABLE: u32 = 0x0004;
/// Every object and the queue at once; the queue joins the wait-all set.
pub(crate) const MWMO_WAITALL: u32 = 0x0001;
/// A user APC queued to the thread ends the wait.
pub(crate) const MWMO_ALERTABLE: u32 = 0x0002;
/// The queue occupies one wait slot, so a caller may name at most one fewer.
pub(crate) const MAXIMUM_WAIT_OBJECTS: u32 = 64;
pub(crate) const WAIT_OBJECT_0: u32 = 0;
pub(crate) const WAIT_TIMEOUT: u32 = 0x0000_0102;
pub(crate) const WAIT_IO_COMPLETION: u32 = 0x0000_00c0;
pub(crate) const WAIT_FAILED: u32 = 0xffff_ffff;
pub(crate) const INFINITE: u32 = 0xffff_ffff;
pub(crate) const ERROR_INVALID_PARAMETER: u32 = 87;

/// The select a message wait's flags ask for. # C: O(1)
pub(crate) const fn select_op(flags: u32) -> sched::nt_object::SelectOp {
    if flags & MWMO_WAITALL != 0 { sched::nt_object::SelectOp::All } else { sched::nt_object::SelectOp::Any }
}

/// Whether a queued user APC ends the message wait. # C: O(1)
pub(crate) const fn alertable(flags: u32) -> bool { flags & MWMO_ALERTABLE != 0 }

/// A count leaving no slot for the queue handle refuses the wait. # C: O(1)
pub(crate) const fn count_admitted(count: u32) -> bool { count < MAXIMUM_WAIT_OBJECTS }

/// The queue is appended after the caller's objects, so it answers at `count`. # C: O(1)
pub(crate) const fn queue_result(count: u32) -> u32 { WAIT_OBJECT_0 + count }

/// # C: O(1)
pub(crate) const fn object_result(index: u32) -> u32 { WAIT_OBJECT_0 + index }

/// Deadline in monotonic nanoseconds; an infinite timeout has none. # C: O(1)
pub(crate) const fn deadline_ns(now_ns: u64, timeout_ms: u32) -> Option<u64> {
    if timeout_ms == INFINITE { return None; }
    Some(now_ns.saturating_add((timeout_ms as u64).saturating_mul(1_000_000)))
}

/// Classes whose queued (not only newly arrived) work satisfies the wait:
/// all of `mask` for `MWMO_INPUTAVAILABLE`, else none, so a message the
/// thread has already looked at no longer ends the wait. # C: O(1)
pub(crate) const fn wake_mask(flags: u32, mask: u32) -> u32 { if flags & MWMO_INPUTAVAILABLE != 0 { mask } else { 0 } }

/// A message wait latches the process input-idle state before it parks,
/// unless it is a sender waiting for its reply: that thread is blocked in a
/// send, not waiting for input. # C: O(1)
pub(crate) const fn latches_input_idle(changed_mask: u32) -> bool {
    changed_mask & ipc::win32_window::queue_status::QS_SMRESULT == 0
}

/// `WaitMessage` reports success for anything but an outright failure. # C: O(1)
pub(crate) const fn wait_message_result(status: u32) -> u64 { (status != WAIT_FAILED) as u64 }

/// `WAIT_ABANDONED_0`: the satisfied object was a mutant whose owner ended
/// holding it.
pub(crate) const WAIT_ABANDONED_0: u32 = 0x0000_0080;
/// Key a message wait's restart record carries: its timeout is a value, not
/// a pointer, and no pointer-timed wait records the null pointer.
#[allow(dead_code)] // Standalone boundary tests include this owner without nt_wait's restart path.
pub(crate) const RESTART_TIMEOUT_KEY: u64 = 0;

/// The value a message wait over `count` objects reports for a select
/// outcome (the queue is the slot after the objects); `None` for a wait a
/// Linux signal interrupted, which is restarted. # C: O(1)
pub(crate) const fn select_result(outcome: sched::nt_object::SelectOutcome, count: u32) -> Option<u32> {
    use sched::nt_object::SelectOutcome as Outcome;
    match outcome {
        Outcome::Satisfied(done) if done.index as u32 >= count => Some(queue_result(count)),
        Outcome::Satisfied(done) if done.abandoned => Some(WAIT_ABANDONED_0 + done.index as u32),
        Outcome::Satisfied(done) => Some(object_result(done.index as u32)),
        Outcome::Alerted => Some(0x101),
        Outcome::UserApc => Some(WAIT_IO_COMPLETION),
        Outcome::TimedOut => Some(WAIT_TIMEOUT),
        Outcome::Interrupted => None,
    }
}

#[cfg(test)]
#[path = "../tests/queue_wait.rs"]
mod tests;
