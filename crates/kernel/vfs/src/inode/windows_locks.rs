//! Inode-owned NT byte-range locks.
//!
//! A lock belongs to one open (`fd`, an NT file object identity) and one
//! process. Ranges are `[start, end)`, `end == 0` meaning to the end of every
//! file offset. An exclusive request conflicts with every overlapping lock,
//! its own open's included; a shared request conflicts only with another
//! open's overlapping exclusive lock. Locks never merge: an unlock names one
//! lock by its exact range. A request that waits is queued and granted, in
//! arrival order, when a removal clears its conflict; its completion runs
//! outside the lock with the final status.

extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use sync::{Inode as InodeLockClass, Spinlock};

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

struct Waiting { id: u64, range: LockRange, completion: LockCompletion }

struct State { held: Vec<LockRange>, waiting: Vec<Waiting>, next: u64 }

/// One canonical NT lock owner for every open of an inode.
pub struct WindowsLockContext { state: Spinlock<State, InodeLockClass> }

impl Default for WindowsLockContext { fn default() -> Self { Self::new() } }

impl WindowsLockContext {
    pub const fn new() -> Self { Self { state: Spinlock::new(State { held: Vec::new(), waiting: Vec::new(), next: 1 }) } }

    /// Take `range`, or refuse it (`wait == None`), or queue it with the
    /// completion `wait` holds. # C: O(N_locks)
    pub fn lock(&self, range: LockRange, wait: Option<LockCompletion>) -> LockGrant {
        let mut state = self.state.lock();
        if !state.held.iter().any(|held| held.refuses(&range)) { state.held.push(range); return LockGrant::Granted; }
        let Some(completion) = wait else { return LockGrant::Conflict; };
        let id = state.next;
        state.next += 1;
        state.waiting.push(Waiting { id, range, completion });
        LockGrant::Queued(id)
    }

    /// Withdraw queued request `id`, completing it cancelled; false when it
    /// was already granted. # C: O(N_waiting)
    pub fn withdraw(&self, id: u64) -> bool {
        let waiting = {
            let mut state = self.state.lock();
            let Some(index) = state.waiting.iter().position(|entry| entry.id == id) else { return false; };
            state.waiting.remove(index)
        };
        (waiting.completion)(STATUS_CANCELLED);
        true
    }

    /// Remove the lock `fd` holds with exactly `[start, end)`. # C: O(N_locks)
    pub fn unlock(&self, fd: u64, start: u64, end: u64) -> Result<(), u32> {
        let granted = {
            let mut state = self.state.lock();
            let index = state.held.iter().position(|held| held.fd == fd && held.start == start && held.end == end).ok_or(STATUS_RANGE_NOT_LOCKED)?;
            state.held.remove(index);
            grant(&mut state)
        };
        run(granted);
        Ok(())
    }

    /// Remove every lock and queued request of open `fd`: its last handle
    /// closed. # C: O(N_locks)
    pub fn remove_fd(&self, fd: u64) { self.remove(|range| range.fd == fd); }

    /// Remove every lock and queued request of process `pid`: it ended,
    /// whichever process still holds the open. # C: O(N_locks)
    pub fn remove_process(&self, pid: u32) { self.remove(|range| range.pid == pid); }

    fn remove(&self, gone: impl Fn(&LockRange) -> bool) {
        let (granted, withdrawn) = {
            let mut state = self.state.lock();
            state.held.retain(|held| !gone(held));
            let (withdrawn, kept): (Vec<Waiting>, Vec<Waiting>) = core::mem::take(&mut state.waiting).into_iter().partition(|entry| gone(&entry.range));
            state.waiting = kept;
            (grant(&mut state), withdrawn)
        };
        for entry in withdrawn { (entry.completion)(STATUS_CANCELLED); }
        run(granted);
    }

    /// Locks held, for queries and tests. # C: O(N_locks)
    pub fn held(&self) -> Vec<LockRange> { self.state.lock().held.clone() }

    /// Whether process `pid` holds or waits for a lock here. # C: O(N_locks)
    pub fn involves(&self, pid: u32) -> bool {
        let state = self.state.lock();
        state.held.iter().any(|held| held.pid == pid) || state.waiting.iter().any(|entry| entry.range.pid == pid)
    }
}

/// Grant every queued request no held lock refuses any more, in arrival
/// order; returns their completions. # C: O(N_waiting × N_locks)
fn grant(state: &mut State) -> Vec<LockCompletion> {
    let mut granted = Vec::new();
    let mut index = 0;
    while index < state.waiting.len() {
        let range = state.waiting[index].range;
        if state.held.iter().any(|held| held.refuses(&range)) { index += 1; continue; }
        state.held.push(range);
        granted.push(state.waiting.remove(index).completion);
    }
    granted
}

fn run(granted: Vec<LockCompletion>) { for completion in granted { completion(STATUS_SUCCESS); } }

#[cfg(test)]
#[path = "windows_locks_tests.rs"]
mod tests;
