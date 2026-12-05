// NT byte-range locks, kept in the inode's one lock context (`context.rs`)
// beside the POSIX records, under the same lock, so the two kinds see each
// other: an NT lock conflicts with another owner's overlapping record lock
// unless both read, and a record lock conflicts with an overlapping NT lock
// the same way, as if every NT lock were a record lock of one foreign owner
// (`RecordOwner::Nt`).
//
// Among themselves NT locks follow the NT rule: a lock belongs to one open
// (`fd`, an NT file object identity) and one process; ranges are
// `[start, end)`, `end == 0` meaning to the end of every file offset; an
// exclusive request conflicts with every overlapping NT lock, its own
// open's included; a shared one only with another open's exclusive lock.
// Locks never merge: an unlock names one lock by its exact range. A request
// that waits is queued and granted, in arrival order, when a removal (NT or
// record) clears its conflict; its completion runs outside the lock.

extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use super::records::{RecordLock, RecordOwner, F_RDLCK, F_WRLCK, RECORD_END_MAX};

/// `STATUS_SUCCESS`, the status a granted queued request completes with.
pub const STATUS_SUCCESS: u32 = 0;
/// `STATUS_FILE_LOCK_CONFLICT`: refused without waiting.
pub const STATUS_FILE_LOCK_CONFLICT: u32 = 0xc000_0054;
/// `STATUS_RANGE_NOT_LOCKED`: no lock of this open has exactly that range.
pub const STATUS_RANGE_NOT_LOCKED: u32 = 0xc000_007e;
/// `STATUS_INVALID_PARAMETER`: the range wraps past the last offset.
pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
/// `STATUS_CANCELLED`: a queued request withdrawn before its grant.
pub const STATUS_CANCELLED: u32 = 0xc000_0120;

/// Completion of a queued request, run once with its final status.
pub type LockCompletion = Box<dyn FnOnce(u32) + Send>;

/// One requested or held range.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LockRange { pub fd: u64, pub pid: u32, pub shared: bool, pub start: u64, pub end: u64 }

/// The range `[offset, offset + count)`; a sum of exactly 2^64 is the open
/// end, any other wrap is refused. # C: O(1)
pub const fn lock_range(offset: u64, count: u64) -> Result<(u64, u64), u32> {
    let end = offset.wrapping_add(count);
    if end != 0 && end < offset { return Err(STATUS_INVALID_PARAMETER); }
    Ok((offset, end))
}

impl LockRange {
    fn overlaps(&self, start: u64, end: u64) -> bool {
        !(self.end != 0 && start >= self.end) && !(end != 0 && self.start >= end)
    }

    /// Whether `self`, held, refuses `request`. # C: O(1)
    fn refuses(&self, request: &LockRange) -> bool {
        self.overlaps(request.start, request.end) && !(request.shared && (self.shared || self.fd == request.fd))
    }
}

/// Outcome of one lock request.
pub enum LockGrant {
    /// Held now.
    Granted,
    /// Refused: a conflicting lock is held and the request does not wait.
    Conflict,
    /// Queued; the completion runs when it is granted or withdrawn.
    Queued(u64),
}

pub(super) struct Waiting { id: u64, range: LockRange, completion: LockCompletion }

/// NT lock state of one inode: held locks, queued requests, next id.
pub(super) struct NtState { pub(super) held: Vec<LockRange>, waiting: Vec<Waiting>, next: u64 }

impl NtState {
    pub(super) const fn new() -> Self { Self { held: Vec::new(), waiting: Vec::new(), next: 1 } }
}

/// `[start, end)` with the open end as the record lock end. # C: O(1)
const fn record_end(end: u64) -> u64 { if end == 0 { RECORD_END_MAX } else { end } }

const fn overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool { a_start < b_end && b_start < a_end }

/// Whether a record lock refuses NT request `range`: overlapping, not both read. # C: O(1)
fn record_refuses(record: &RecordLock, range: &LockRange) -> bool {
    overlap(record.start, record.end, range.start, record_end(range.end)) && !(range.shared && record.l_type == F_RDLCK)
}

/// The NT lock that refuses record request `req`, as the record lock of
/// the one NT owner. # C: O(N_nt)
pub(super) fn refusing_record(nt: &NtState, req: &RecordLock) -> Option<RecordLock> {
    nt.held.iter().find(|held| overlap(held.start, record_end(held.end), req.start, req.end) && !(held.shared && req.l_type == F_RDLCK))
        .map(|held| RecordLock { l_type: if held.shared { F_RDLCK } else { F_WRLCK }, start: held.start, end: record_end(held.end), owner: RecordOwner::Nt, pid: held.pid })
}

/// Whether `range` may be held now beside `held` NT locks and `records`. # C: O(N)
fn admits(held: &[LockRange], records: &[RecordLock], range: &LockRange) -> bool {
    !held.iter().any(|lock| lock.refuses(range)) && !records.iter().any(|record| record_refuses(record, range))
}

/// Take `range`, refuse it (`wait == None`), or queue it. # C: O(N)
pub(super) fn lock(nt: &mut NtState, records: &[RecordLock], range: LockRange, wait: Option<LockCompletion>) -> LockGrant {
    if admits(&nt.held, records, &range) { nt.held.push(range); return LockGrant::Granted; }
    let Some(completion) = wait else { return LockGrant::Conflict; };
    let id = nt.next;
    nt.next += 1;
    nt.waiting.push(Waiting { id, range, completion });
    LockGrant::Queued(id)
}

/// Take queued request `id` out, for its cancelled completion. # C: O(N_waiting)
pub(super) fn withdraw(nt: &mut NtState, id: u64) -> Option<LockCompletion> {
    let index = nt.waiting.iter().position(|entry| entry.id == id)?;
    Some(nt.waiting.remove(index).completion)
}

/// Remove `fd`'s lock with exactly `[start, end)`. # C: O(N_nt)
pub(super) fn unlock(nt: &mut NtState, fd: u64, start: u64, end: u64) -> Result<(), u32> {
    let index = nt.held.iter().position(|held| held.fd == fd && held.start == start && held.end == end).ok_or(STATUS_RANGE_NOT_LOCKED)?;
    nt.held.remove(index);
    Ok(())
}

/// Remove every lock and queued request `gone` selects; returns whether a
/// lock went and the withdrawn requests' completions. # C: O(N_nt)
pub(super) fn remove(nt: &mut NtState, gone: impl Fn(&LockRange) -> bool) -> (bool, Vec<LockCompletion>) {
    let before = nt.held.len();
    nt.held.retain(|held| !gone(held));
    let (withdrawn, kept): (Vec<Waiting>, Vec<Waiting>) = core::mem::take(&mut nt.waiting).into_iter().partition(|entry| gone(&entry.range));
    nt.waiting = kept;
    (nt.held.len() != before, withdrawn.into_iter().map(|entry| entry.completion).collect())
}

/// Whether process `pid` holds or waits for an NT lock. # C: O(N_nt)
pub(super) fn involves(nt: &NtState, pid: u32) -> bool {
    nt.held.iter().any(|held| held.pid == pid) || nt.waiting.iter().any(|entry| entry.range.pid == pid)
}

/// Grant every queued request nothing refuses any more, in arrival order;
/// returns their completions. # C: O(N_waiting × N)
pub(super) fn grant(nt: &mut NtState, records: &[RecordLock]) -> Vec<LockCompletion> {
    let mut granted = Vec::new();
    let mut index = 0;
    while index < nt.waiting.len() {
        let range = nt.waiting[index].range;
        if !admits(&nt.held, records, &range) { index += 1; continue; }
        nt.held.push(range);
        granted.push(nt.waiting.remove(index).completion);
    }
    granted
}

#[cfg(test)]
#[path = "nt_tests.rs"]
mod tests;
