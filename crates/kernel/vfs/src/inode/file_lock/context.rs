// Linux `inode->i_flctx` (`struct file_lock_context`): the inode-owned
// advisory-lock state. `flc_flock` holds BSD `flock(2)` locks, whose owner is
// the open file description; `flc_posix` holds `fcntl(2)` byte-range records,
// whose owner is the descriptor table (POSIX) or the description (OFD); `nt`
// holds NT byte-range locks (`nt.rs`), which conflict with records as the
// records of one foreign owner. Every list lives under ONE lock, as Linux's
// `flc_lock` does, and shares ONE wait key so any release wakes every kind of
// parked contender; a record release also grants queued NT requests.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use sync::{Inode as InodeLockClass, Spinlock};

use super::nt::{self, LockCompletion, LockGrant, LockRange, NtState};
use super::records::{self, RecordLock, RecordOwner, RecordTry};

/// BSD whole-file advisory-lock mode (`LOCK_SH` / `LOCK_EX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlockKind { Shared, Exclusive }

/// Non-sleeping flock admission result. The syscall layer supplies `LOCK_NB`
/// policy or arms its inode wait queue after `Blocked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlockTry {
    Acquired,
    /// Linux replacement is non-atomic: a blocked conversion has already
    /// released the caller's old flock. `released` tells the caller to wake
    /// contenders after dropping this context's state lock.
    Blocked { released: bool },
}

#[derive(Clone, Copy)]
struct FlockHolder { file_id: usize, kind: FlockKind }

struct FileLockState { flock: Vec<FlockHolder>, posix: Vec<RecordLock>, nt: NtState }

/// Canonical per-inode advisory-lock context (Linux `struct
/// file_lock_context`).
pub struct FileLockContext {
    state: Spinlock<FileLockState, InodeLockClass>,
    ever_used: AtomicBool,
}

impl FileLockContext {
    /// Construct empty inode lock state. # C: O(1)
    pub fn new() -> Self {
        Self {
            state: Spinlock::new(FileLockState { flock: Vec::new(), posix: Vec::new(), nt: NtState::new() }),
            ever_used: AtomicBool::new(false),
        }
    }

    fn mark_used(&self) { self.ever_used.store(true, Ordering::Release); }

    /// Attempt BSD flock acquisition/conversion without sleeping. Linux
    /// removes a caller's existing flock before conflict detection, so a
    /// failed conversion is non-atomic and leaves no old flock behind.
    /// # C: O(N_holders)
    pub fn try_flock(&self, file_id: usize, want: FlockKind) -> FlockTry {
        self.mark_used();
        let mut st = self.state.lock();
        Self::try_flock_locked(&mut st, file_id, want)
    }

    /// Attempt a flock and, if it conflicts, publish the running task on this
    /// inode's wait queue while the lock-state gate is still held. The caller
    /// drops the gate before scheduling, so unlock cannot lose a wakeup.
    /// # C: O(N_holders)
    pub fn flock_or_park(&self, file_id: usize, want: FlockKind) -> FlockTry {
        self.mark_used();
        let mut st = self.state.lock();
        let result = Self::try_flock_locked(&mut st, file_id, want);
        if matches!(result, FlockTry::Blocked { .. }) { crate::file_lock_park(self.wait_key()); }
        result
    }

    fn try_flock_locked(st: &mut FileLockState, file_id: usize, want: FlockKind) -> FlockTry {
        let before = st.flock.len();
        st.flock.retain(|h| h.file_id != file_id);
        let released = st.flock.len() != before;
        let other = !st.flock.is_empty();
        let exclusive = st.flock.iter().any(|h| h.kind == FlockKind::Exclusive);
        let blocked = match want {
            FlockKind::Exclusive => other,
            FlockKind::Shared => exclusive,
        };
        if blocked { return FlockTry::Blocked { released }; }
        st.flock.push(FlockHolder { file_id, kind: want });
        FlockTry::Acquired
    }

    /// Stable scheduler wait key for this inode-owned context. # C: O(1)
    pub fn wait_key(&self) -> usize { self as *const Self as usize }

    /// Remove this open-description's BSD flock. `true` means a holder was
    /// removed and waiters may be woken after the context lock is released.
    /// # C: O(N_holders)
    pub fn unlock_flock(&self, file_id: usize) -> bool {
        let mut st = self.state.lock();
        let before = st.flock.len();
        st.flock.retain(|h| h.file_id != file_id);
        st.flock.len() != before
    }

    /// Return this file description's BSD flock mode for diagnostics/tests.
    /// # C: O(N_holders)
    pub fn flock_kind(&self, file_id: usize) -> Option<FlockKind> {
        self.state.lock().flock.iter().find(|h| h.file_id == file_id).map(|h| h.kind)
    }

    /// Linux `posix_lock_inode` with `conflock == NULL`: apply `req` if no
    /// foreign lock overlaps, else report the blocker WITHOUT sleeping.
    /// `F_UNLCK` never blocks. # C: O(N_records^2)
    pub fn try_record_lock(&self, req: &RecordLock) -> RecordTry {
        self.mark_used();
        let result = { let mut st = self.state.lock(); Self::try_record_locked(&mut st, req) };
        if matches!(result, RecordTry::Acquired { released: true }) { self.grant_nt(); }
        result
    }

    /// Apply `req` and, on conflict, publish the running task on this inode's
    /// wait queue while the state gate is still held — the same lost-wakeup
    /// close as [`Self::flock_or_park`], for `F_SETLKW`. # C: O(N_records^2)
    pub fn record_lock_or_park(&self, req: &RecordLock) -> RecordTry {
        self.mark_used();
        let mut st = self.state.lock();
        let result = Self::try_record_locked(&mut st, req);
        if matches!(result, RecordTry::Blocked { .. }) { crate::file_lock_park(self.wait_key()); }
        drop(st);
        if matches!(result, RecordTry::Acquired { released: true }) { self.grant_nt(); }
        result
    }

    fn try_record_locked(st: &mut FileLockState, req: &RecordLock) -> RecordTry {
        if let Some(blocker) = records::find_conflict(&st.posix, req).or_else(|| nt::refusing_record(&st.nt, req)) {
            return RecordTry::Blocked { blocker: blocker.owner };
        }
        RecordTry::Acquired { released: records::apply(&mut st.posix, req) }
    }

    /// `F_GETLK` support: describe the lock
    /// that would block `req`, or `None` when `req` would succeed.
    /// # C: O(N_records)
    pub fn probe_record_lock(&self, req: &RecordLock) -> Option<RecordLock> {
        let st = self.state.lock();
        records::find_conflict(&st.posix, req).or_else(|| nt::refusing_record(&st.nt, req))
    }

    /// Drop every byte-range
    /// record `owner` holds on this inode. `true` means waiters must be woken
    /// once the state lock is dropped. # C: O(N_records)
    pub fn remove_records_for(&self, owner: RecordOwner) -> bool {
        if !self.ever_used.load(Ordering::Acquire) { return false; }
        let removed = records::remove_owner(&mut self.state.lock().posix, owner);
        if removed { self.grant_nt(); }
        removed
    }

    /// Type of the record covering `off` for `owner`, for diagnostics/tests.
    /// # C: O(N_records)
    pub fn record_lock_kind(&self, owner: RecordOwner, off: u64) -> Option<i16> {
        self.state.lock().posix.iter()
            .find(|e| e.owner == owner && e.start <= off && off < e.end)
            .map(|e| e.l_type)
    }

    /// Live record count for this inode, for tests asserting the split/merge
    /// pass does not leak entries. # C: O(1)
    pub fn record_lock_count(&self) -> usize { self.state.lock().posix.len() }

    /// For a final `fput`:
    /// releases the description's BSD flock AND its OFD byte-range records.
    /// `true` means waiters must be woken. # C: O(N_holders + N_records)
    pub fn release_file(&self, file_id: usize) -> bool {
        if !self.ever_used.load(Ordering::Acquire) { return false; }
        let mut st = self.state.lock();
        let before = st.flock.len();
        st.flock.retain(|h| h.file_id != file_id);
        let flock_gone = st.flock.len() != before;
        let records_gone = records::remove_owner(&mut st.posix, RecordOwner::Ofd(file_id));
        drop(st);
        if records_gone { self.grant_nt(); }
        flock_gone || records_gone
    }

    /// Grant the queued NT requests a record release unblocked; their
    /// completions run after the lock drops. # C: O(N_waiting × N)
    fn grant_nt(&self) {
        let granted = { let mut st = self.state.lock(); let st = &mut *st; nt::grant(&mut st.nt, &st.posix) };
        for completion in granted { completion(nt::STATUS_SUCCESS); }
    }

    /// An NT lock or queued request went: grant what it unblocked, then wake
    /// the record-lock contenders parked on this inode. # C: O(N)
    fn nt_released(&self, released: bool, withdrawn: Vec<LockCompletion>) {
        for completion in withdrawn { completion(nt::STATUS_CANCELLED); }
        if !released { return; }
        self.grant_nt();
        crate::file_lock_wake(self.wait_key());
    }

    /// Take NT lock `range`, refuse it (`wait == None`), or queue it with the
    /// completion `wait` holds. Record locks of every owner are consulted.
    /// # C: O(N)
    pub fn nt_lock(&self, range: LockRange, wait: Option<LockCompletion>) -> LockGrant {
        let mut st = self.state.lock();
        let st = &mut *st;
        nt::lock(&mut st.nt, &st.posix, range, wait)
    }

    /// Withdraw queued NT request `id`, completing it cancelled; false when
    /// it was already granted. # C: O(N_waiting)
    pub fn nt_withdraw(&self, id: u64) -> bool {
        let Some(completion) = nt::withdraw(&mut self.state.lock().nt, id) else { return false };
        completion(nt::STATUS_CANCELLED);
        true
    }

    /// Remove the NT lock open `fd` holds with exactly `[start, end)`. # C: O(N)
    pub fn nt_unlock(&self, fd: u64, start: u64, end: u64) -> Result<(), u32> {
        nt::unlock(&mut self.state.lock().nt, fd, start, end)?;
        self.nt_released(true, Vec::new());
        Ok(())
    }

    /// Remove every NT lock and queued request of open `fd`. # C: O(N)
    pub fn nt_remove_fd(&self, fd: u64) {
        let (released, withdrawn) = nt::remove(&mut self.state.lock().nt, |range| range.fd == fd);
        self.nt_released(released, withdrawn);
    }

    /// Remove every NT lock and queued request of process `pid`. # C: O(N)
    pub fn nt_remove_process(&self, pid: u32) {
        let (released, withdrawn) = nt::remove(&mut self.state.lock().nt, |range| range.pid == pid);
        self.nt_released(released, withdrawn);
    }

    /// NT locks held, for queries and tests. # C: O(N_nt)
    pub fn nt_held(&self) -> Vec<LockRange> { self.state.lock().nt.held.clone() }

    /// Whether process `pid` holds or waits for an NT lock here. # C: O(N_nt)
    pub fn nt_involves(&self, pid: u32) -> bool { nt::involves(&self.state.lock().nt, pid) }
}

impl Default for FileLockContext {
    fn default() -> Self { Self::new() }
}
