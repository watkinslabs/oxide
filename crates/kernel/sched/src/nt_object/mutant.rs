use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;

/// Mutants each NT thread owns, keyed by owner tid: the per-thread owned list
/// thread termination walks to abandon them. Entries are added when a thread
/// takes a free tracked mutant and removed when it fully releases it.
static OWNED: Spinlock<BTreeMap<u64, Vec<Weak<NtMutant>>>, TaskListClass> = Spinlock::new(BTreeMap::new());

/// Re-entrant NT mutant state. Ownership is a thread id, not a process id;
/// this is the distinction that makes recursive waits and release validation
/// observable to Wine-derived `RtlEnterCriticalSection` implementations.
pub struct NtMutant {
    owner: AtomicU64,
    recursion: AtomicU32,
    /// Owner terminated holding it; cleared by the next acquisition.
    abandoned: AtomicBool,
    /// Current ownership was taken from the abandoned state and its acquirer
    /// has not yet reported that through its wait status.
    abandoned_grant: AtomicBool,
    /// Self reference for the owner index; empty for an untracked mutant.
    this: Weak<NtMutant>,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    waiters: WaitList,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    blocks: super::WaitBlocks,
}

impl NtMutant {
    /// Construct a kernel-internal mutant, optionally owned by its creating
    /// thread. It is not on any owned list, so thread exit never abandons it. # C: O(1)
    pub fn new(owner: Option<u64>) -> Self { Self::with_index(owner, Weak::new()) }

    /// Construct an NT mutant object whose ownership thread exit abandons. # C: O(1)
    pub fn new_shared(owner: Option<u64>) -> Arc<Self> {
        let mutant = Arc::new_cyclic(|this| Self::with_index(owner, this.clone()));
        if let Some(tid) = owner.filter(|tid| *tid != 0) { mutant.index_owner(tid); }
        mutant
    }

    fn with_index(owner: Option<u64>, this: Weak<NtMutant>) -> Self {
        Self { owner: AtomicU64::new(owner.unwrap_or(0)), recursion: AtomicU32::new(if owner.is_some() { 1 } else { 0 }),
            abandoned: AtomicBool::new(false), abandoned_grant: AtomicBool::new(false), this,
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            waiters: WaitList::new(),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            blocks: super::WaitBlocks::new() }
    }

    fn index_owner(&self, tid: u64) {
        if self.this.strong_count() == 0 { return; }
        OWNED.lock().entry(tid).or_default().push(self.this.clone());
    }

    fn unindex_owner(&self, tid: u64) {
        if self.this.strong_count() == 0 { return; }
        let mut owned = OWNED.lock();
        if let Some(list) = owned.get_mut(&tid) {
            list.retain(|entry| !Weak::ptr_eq(entry, &self.this));
            if list.is_empty() { owned.remove(&tid); }
        }
    }

    /// Return whether this thread can acquire the mutant immediately. # C: O(1)
    pub fn is_signaled_for(&self, tid: u64) -> bool {
        let owner = self.owner.load(Ordering::Acquire);
        owner == 0 || owner == tid
    }

    /// Acquire the mutant or recursively increase this thread's ownership.
    /// Taking an abandoned mutant clears its abandoned state and leaves the
    /// grant for [`Self::take_abandoned_grant`]. # C: O(1)
    pub fn try_acquire(&self, tid: u64) -> bool {
        let taken = { let _g = super::dispatcher::lock(); self.try_acquire_locked(tid) };
        if taken == Some(true) { self.index_owner(tid); }
        taken.is_some()
    }

    /// [`Self::try_acquire`] under the held dispatcher lock: `Some(true)`
    /// for a new owner, whom the caller indexes with
    /// [`Self::index_acquired`] after the lock drops; `Some(false)` for a
    /// recursive acquisition. # C: O(1)
    pub(super) fn try_acquire_locked(&self, tid: u64) -> Option<bool> {
        if tid == 0 { return None; }
        let owner = self.owner.load(Ordering::Acquire);
        if owner == tid { return self.recursion.fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| count.checked_add(1)).ok().map(|_| false); }
        if owner != 0 { return None; }
        if self.owner.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            self.recursion.store(1, Ordering::Release);
            self.abandoned_grant.store(self.abandoned.swap(false, Ordering::AcqRel), Ordering::Release);
            Some(true)
        } else { None }
    }

    /// Record `tid`'s new ownership for thread-exit abandonment. # C: O(1)
    pub(super) fn index_acquired(&self, tid: u64) { self.index_owner(tid); }

    /// Whether `tid`'s ownership came from an abandoned mutant, reported once:
    /// the wait that acquired it answers `STATUS_ABANDONED_WAIT_0 + index`. # C: O(1)
    pub fn take_abandoned_grant(&self, tid: u64) -> bool {
        tid != 0 && self.owner.load(Ordering::Acquire) == tid && self.abandoned_grant.swap(false, Ordering::AcqRel)
    }

    /// Release one recursive level and return the previous NT count. The NT
    /// count is one less the recursion: 1 free, 0 owned once, -1 owned
    /// twice. # C: O(1)
    pub fn release(&self, tid: u64) -> Result<i32, ()> {
        if tid == 0 || self.owner.load(Ordering::Acquire) != tid { return Err(()); }
        let count = self.recursion.load(Ordering::Acquire);
        if count == 0 { return Err(()); }
        let previous = nt_count(count);
        if count == 1 { self.disown(tid, false); }
        else { self.recursion.store(count - 1, Ordering::Release); }
        Ok(previous)
    }

    /// Drop every recursion level `tid` holds; `abandon` marks the mutant so
    /// the next acquirer learns its previous owner died holding it.
    fn disown(&self, tid: u64, abandon: bool) {
        self.unindex_owner(tid);
        self.abandoned_grant.store(false, Ordering::Release);
        if abandon { self.abandoned.store(true, Ordering::Release); }
        self.recursion.store(0, Ordering::Release);
        self.owner.store(0, Ordering::Release);
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        { self.waiters.wake_all(); self.blocks.wake(); }
    }

    /// Wait blocks of the multi-object waits naming this mutant. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub(crate) fn blocks(&self) -> &super::WaitBlocks { &self.blocks }

    /// Return the NT basic-information view for this thread:
    /// `(current count, owned by caller, abandoned)`. # C: O(1)
    pub fn basic_info(&self, tid: u64) -> (i32, bool, bool) {
        let owner = self.owner.load(Ordering::Acquire);
        (nt_count(self.recursion.load(Ordering::Acquire)), owner == tid && tid != 0, self.abandoned.load(Ordering::Acquire))
    }

    /// NT count of the mutant now, reported as the previous count of a
    /// release that fails because the caller does not own it. # C: O(1)
    pub fn current_count(&self) -> i32 { nt_count(self.recursion.load(Ordering::Acquire)) }
}

/// NT count of a mutant held `recursion` times. # C: O(1)
pub const fn nt_count(recursion: u32) -> i32 { 1i32.wrapping_sub(recursion as i32) }

/// The recursion count the Wine server protocol carries for an NT count;
/// its client converts back with `1 - count`. # C: O(1)
pub const fn server_count(nt: i32) -> u32 { 1i32.wrapping_sub(nt) as u32 }

impl NtMutant {

    /// Wait and acquire using the scheduler predicate protocol. # C: O(N_wakeups)
    /// # SAFETY: caller is process context and keeps this object alive through the wait.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait(&self, tid: u64, deadline_ns: u64, now: impl Fn() -> u64) -> crate::WaitOutcome {
        // SAFETY: the predicate only accesses this live mutant and its owned wait list.
        unsafe { crate::live::wait_event_interruptible_until(&self.waiters, deadline_ns, now, || self.try_acquire(tid)) }
    }

    /// Alertable mutant wait with a distinct native APC outcome. # C: O(N_wakeups)
    /// # SAFETY: caller is process context and keeps this object alive.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_alertable(&self, tid: u64, deadline_ns: u64, now: impl Fn() -> u64,
                                 apc: impl FnMut() -> bool) -> crate::NtWaitOutcome {
        // SAFETY: forwarded to the scheduler alertable wait contract.
        unsafe { crate::live::wait_event_interruptible_until_user_apc(&self.waiters,
            deadline_ns, now, apc, || self.try_acquire(tid)) }
    }
}

/// Abandon every NT mutant thread `tid` still owns: clear the owner, mark it
/// abandoned and wake its waiters. Runs on both thread-exit paths.
/// # C: O(N_owned)
pub fn abandon_owned_mutants(tid: u64) {
    if tid == 0 { return; }
    let Some(owned) = OWNED.lock().remove(&tid) else { return; };
    for mutant in owned.iter().filter_map(Weak::upgrade) {
        if mutant.owner.load(Ordering::Acquire) == tid { mutant.disown(tid, true); }
    }
}

#[cfg(test)]
#[path = "mutant/tests.rs"]
mod tests;
