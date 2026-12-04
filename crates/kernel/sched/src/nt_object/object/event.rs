//! Native NT event: signal state, pulses and the waits that consume them.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;

/// Native event state backed by the scheduler's wait primitive.
pub struct NtEvent {
    manual_reset: bool,
    signaled: core::sync::atomic::AtomicBool,
    pulse_epoch: core::sync::atomic::AtomicU64,
    pulse_claimed: core::sync::atomic::AtomicU64,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    waiters: WaitList,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub(in crate::nt_object) blocks: crate::nt_object::WaitBlocks,
}

impl NtEvent {
    pub(super) fn new(manual_reset: bool, initial_state: bool) -> Self {
        Self { manual_reset, signaled: core::sync::atomic::AtomicBool::new(initial_state),
            pulse_epoch: core::sync::atomic::AtomicU64::new(0),
            pulse_claimed: core::sync::atomic::AtomicU64::new(0),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            waiters: WaitList::new(),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            blocks: crate::nt_object::WaitBlocks::new() }
    }

    /// Create a shared event a non-event object signals through. # C: O(1)
    pub fn new_shared(manual_reset: bool, initial_state: bool) -> Arc<Self> { Arc::new(Self::new(manual_reset, initial_state)) }

    /// Set the event and wake eligible waiters. # C: O(N_waiters)
    pub fn set(&self) {
        self.signaled.store(true, Ordering::Release);
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        { if self.manual_reset { self.waiters.wake_all(); } else { self.waiters.wake_one(); } self.blocks.wake(); }
    }

    /// Reset the event so future waits block. # C: O(1)
    pub fn reset(&self) { let _g = crate::nt_object::dispatcher::lock(); self.signaled.store(false, Ordering::Release); }

    /// Publish one transient signal and wake the eligible existing waiters.
    /// # C: O(N_waiters)
    pub fn pulse(&self) -> bool {
        let previous = self.signaled.swap(true, Ordering::AcqRel);
        let epoch = self.pulse_epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        self.pulse_claimed.store(epoch.wrapping_sub(1), Ordering::Release);
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        { if self.manual_reset { self.waiters.wake_all(); } else { self.waiters.wake_one(); } self.blocks.wake(); }
        let _g = crate::nt_object::dispatcher::lock();
        self.signaled.store(false, Ordering::Release);
        previous
    }

    /// Capture the pulse epoch before entering a wait. # C: O(1)
    pub fn pulse_epoch(&self) -> u64 { self.pulse_epoch.load(Ordering::Acquire) }

    /// Consume a pulse observed after `epoch`; manual events grant it to each
    /// waiter, while synchronization events grant it to one waiter globally.
    /// # C: O(1)
    pub fn try_pulse_since(&self, epoch: &mut u64) -> bool {
        let _g = crate::nt_object::dispatcher::lock();
        self.try_pulse_since_locked(epoch)
    }

    /// Whether a pulse after `epoch` is still claimable, under the held
    /// dispatcher lock. # C: O(1)
    pub(in crate::nt_object) fn pulse_pending_locked(&self, epoch: u64) -> bool {
        let current = self.pulse_epoch.load(Ordering::Acquire);
        current != epoch && (self.manual_reset || self.pulse_claimed.load(Ordering::Acquire) == current.wrapping_sub(1))
    }

    pub(in crate::nt_object) fn try_pulse_since_locked(&self, epoch: &mut u64) -> bool {
        let current = self.pulse_epoch.load(Ordering::Acquire);
        if current == *epoch { return false; }
        if self.manual_reset {
            *epoch = current;
            return true;
        }
        if self.pulse_claimed.compare_exchange(current.wrapping_sub(1), current,
            Ordering::AcqRel, Ordering::Acquire).is_ok() {
            *epoch = current;
            return true;
        }
        *epoch = current;
        false
    }

    /// Consume one signal if available; manual-reset events remain signaled. # C: O(1)
    pub fn try_wait(&self) -> bool {
        if self.manual_reset { return self.signaled.load(Ordering::Acquire); }
        let _g = crate::nt_object::dispatcher::lock();
        self.try_wait_locked()
    }

    pub(in crate::nt_object) fn try_wait_locked(&self) -> bool {
        if self.manual_reset { return self.signaled.load(Ordering::Acquire); }
        self.signaled.compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Read the signal state without consuming it. # C: O(1)
    pub fn is_signaled(&self) -> bool { self.signaled.load(Ordering::Acquire) }

    /// Return whether this event remains signaled after a wait. # C: O(1)
    pub fn is_manual_reset(&self) -> bool { self.manual_reset }

    /// Wait using the scheduler's interruptible predicate protocol. # C: O(N_wakeups)
    /// # SAFETY: caller is process context on a running task with no event
    /// lock held; the scheduler wait loop may block and reacquires no caller lock.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait(&self, deadline_ns: u64, now: impl Fn() -> u64) -> crate::WaitOutcome {
        let mut pulse_epoch = self.pulse_epoch();
        // SAFETY: forwarded to the scheduler predicate loop under the same
        // process-context and lock-ordering contract.
        unsafe { crate::live::wait_event_interruptible_until(&self.waiters, deadline_ns, now,
            || self.try_wait() || self.try_pulse_since(&mut pulse_epoch)) }
    }

    /// Alertable event wait with a distinct native APC outcome. # C: O(N_wakeups)
    /// # SAFETY: caller is process context and owns no event/wait-list lock.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_alertable(&self, deadline_ns: u64, now: impl Fn() -> u64,
                                 apc: impl FnMut() -> bool) -> crate::NtWaitOutcome {
        let mut pulse_epoch = self.pulse_epoch();
        // SAFETY: forwarded to the scheduler alertable wait contract.
        unsafe { crate::live::wait_event_interruptible_until_user_apc(&self.waiters,
            deadline_ns, now, apc,
            || self.try_wait() || self.try_pulse_since(&mut pulse_epoch)) }
    }
}
