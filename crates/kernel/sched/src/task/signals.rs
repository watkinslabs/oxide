use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use sync::{Spinlock, TaskList as TaskListClass};
use vfs::PollSubscribers;

use super::Task;
use crate::signum::{self, DefaultAction, Signum};

use crate::sigsend::{SIG_DFL, SIG_IGN};
const SIG_KTHREAD: u64 = 2;
const SIGACTION_COUNT: usize = 64;
const SA_NOCLDSTOP: u64 = 0x00000001;
const SA_NOCLDWAIT: u64 = 0x00000002;
const SA_SIGINFO:   u64 = 0x00000004;
const SA_RESTORER:  u64 = 0x04000000;
const SA_ONSTACK:   u64 = 0x08000000;
const SA_RESTART:   u64 = 0x10000000;
const SA_NODEFER:   u64 = 0x40000000;
const SA_RESETHAND: u64 = 0x80000000;
#[cfg(target_arch = "aarch64")]
const ARCH_SA_FLAGS: u64 = hal::uregs::aarch64::SA_EXPOSE_TAGBITS;
#[cfg(not(target_arch = "aarch64"))]
const ARCH_SA_FLAGS: u64 = 0;
const UAPI_SA_FLAGS: u64 = SA_NOCLDSTOP | SA_NOCLDWAIT | SA_SIGINFO | SA_RESTORER
    | SA_ONSTACK | SA_RESTART | SA_NODEFER | SA_RESETHAND | ARCH_SA_FLAGS;
/// `SA_IMMUTABLE` — KERNEL-INTERNAL, deliberately absent from `UAPI_SA_FLAGS`
/// so `rt_sigaction` can neither set it nor read it back. The uapi reserves
/// this bit for exactly this use. A signal forced with `HANDLER_EXIT` marks
/// its action immutable, which makes the death final: the disposition can no
/// longer be changed back to a handler, and a tracer can no longer intercept
/// the signal to suppress or replace it.
pub const SA_IMMUTABLE: u64 = 0x0080_0000;
const UNBLOCKABLE_MASK: u64 = Signum::Sigkill.bit() | Signum::Sigstop.bit();
pub const SIG_BLOCK:   u64 = 0;
pub const SIG_UNBLOCK: u64 = 1;
pub const SIG_SETMASK: u64 = 2;

/// Pending-signal bitmap plus the wait source shared with signalfd inodes.
pub struct SignalPending {
    bits: AtomicU64,
    poll: Arc<PollSubscribers>,
}

impl SignalPending {
    /// Empty pending set on the PROCESS' `signalfd` readiness source (Linux
    /// `sighand->signalfd_wqh`, owned by `ThreadGroup`). Never a private list:
    /// a signalfd reads `private | shared`, so an edge raised by any thread —
    /// or by a process-directed publish, which has no thread of its own to
    /// raise it on — must reach every signalfd in the group. # C: O(1)
    pub fn with_poll(poll: Arc<PollSubscribers>) -> Self {
        Self { bits: AtomicU64::new(0), poll }
    }

    /// Backing bitmap for operations serialized by the pending queue. # C: O(1)
    pub(crate) fn bits(&self) -> &AtomicU64 { &self.bits }

    /// Atomic pending-set snapshot. # C: O(1)
    pub fn load(&self, order: Ordering) -> u64 { self.bits.load(order) }

    /// Post pending bits and notify signalfd pollers on a real 0-to-1 transition. # C: O(N_subscribers)
    pub fn fetch_or(&self, bits: u64, order: Ordering) -> u64 {
        let prior = self.bits.fetch_or(bits, order);
        if bits & !prior != 0 { self.poll.notify_mask(vfs::POLL_IN); }
        prior
    }

    /// Clear pending bits without producing a readiness event. # C: O(1)
    pub fn fetch_and(&self, bits: u64, order: Ordering) -> u64 { self.bits.fetch_and(bits, order) }

    /// Clone the source signalfd inodes expose to epoll. # C: O(1)
    pub fn poll_subscribers(&self) -> Arc<PollSubscribers> { Arc::clone(&self.poll) }
}

/// Linux `struct sigaction` core fields per `27§3`.
#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SaHandler {
    /// Handler entry. `0` = SIG_DFL (default disposition); `1` =
    /// SIG_IGN (ignore). Workers use SIG_KTHREAD for explicitly accepted signals.
    pub handler:   u64,
    /// `SA_*` flags (Linux: SA_SIGINFO=0x4, SA_RESTART=0x10000000,
    /// SA_NOCLDSTOP, SA_NODEFER, etc.).
    pub flags:     u64,
    /// Optional return-trampoline (sa_restorer). musl + glibc set
    /// this to a libc-private stub that issues `rt_sigreturn`.
    pub restorer:  u64,
    /// Per-handler additional mask applied during dispatch.
    pub mask:      u64,
}

impl SaHandler {
    /// `sa_handler == SIG_IGN` (Linux `collect_sigign_sigcatch`'s first test).
    /// Exposed so `/proc/<pid>/status`'s `SigIgn`/`SigCgt` read the ONE
    /// disposition encoding rather than re-deriving the sentinel values.
    /// # C: O(1)
    pub fn is_ignored(&self) -> bool { self.handler == SIG_IGN }

    /// `sa_handler == SIG_DFL`. # C: O(1)
    pub fn is_default(&self) -> bool { self.handler == SIG_DFL }

    /// A real user handler is installed — neither `SIG_DFL` nor `SIG_IGN`
    /// (Linux `collect_sigign_sigcatch`'s `sigcatch` branch). # C: O(1)
    pub fn is_caught(&self) -> bool { !self.is_default() && !self.is_ignored() }
}

pub struct SigActions {
    table: Spinlock<[SaHandler; SIGACTION_COUNT], TaskListClass>,
}

impl SigActions {
    /// Fresh Linux sighand action table. # C: O(1)
    pub fn new() -> Self { Self { table: Spinlock::new([SaHandler::default(); SIGACTION_COUNT]) } }

    /// Dispositions inherited from Linux kthreadd at worker birth. # C: O(64)
    pub(crate) fn for_kernel_thread() -> Self {
        let ignored = SaHandler { handler: SIG_IGN, ..SaHandler::default() };
        Self { table: Spinlock::new([ignored; SIGACTION_COUNT]) }
    }

    /// Deep-copy action table for fork/clone without CLONE_SIGHAND. # C: O(64)
    pub fn fork_clone(&self) -> Self { Self { table: Spinlock::new(*self.table.lock()) } }

    /// Copy while clearing caught actions and action metadata. # C: O(64)
    pub fn fork_clone_cleared(&self) -> Self {
        let copy = self.fork_clone(); copy.reset_caught(); copy
    }

    /// Read one action slot for signal delivery. # C: O(1)
    pub fn get(&self, sig: u32) -> SaHandler { self.table.lock()[(sig - 1) as usize] }

    /// Reset caught handlers and all action metadata while retaining ignored
    /// dispositions. The new image inherits no forced disposition.
    /// # C: O(64)
    pub fn reset_caught(&self) {
        let mut t = self.table.lock();
        for slot in t.iter_mut() {
            let handler = if slot.handler == SIG_IGN { SIG_IGN } else { SIG_DFL };
            *slot = SaHandler { handler, ..SaHandler::default() };
        }
    }

    /// Linux `force_sig_info_to_task`'s `action->sa.sa_handler = SIG_DFL`:
    /// overwrite one slot with the default disposition, bypassing
    /// `set_action`'s user-facing validation. A forced signal must reach its
    /// default action even when the process installed SIG_IGN or a handler,
    /// which is what keeps a wild pointer fatal instead of an infinite fault
    /// loop.
    /// # C: O(1)
    pub fn force_default(&self, sig: u32) { self.force_default_flags(sig, 0) }

    /// `force_default` plus `action->sa.sa_flags |= SA_IMMUTABLE` for a
    /// `HANDLER_EXIT` force. The flag is the ONE thing that survives the reset,
    /// and it is what later refuses a `rt_sigaction` on this slot and keeps the
    /// signal out of the tracer's hands.
    /// # C: O(1)
    pub fn force_default_flags(&self, sig: u32, flags: u64) {
        if sig == 0 || sig as usize > SIGACTION_COUNT { return; }
        self.table.lock()[(sig - 1) as usize] = SaHandler { flags, ..SaHandler::default() };
    }

    /// Whether this slot's action was marked immutable by a forced-fatal
    /// delivery. # C: O(1)
    pub fn is_immutable(&self, sig: u32) -> bool {
        if sig == 0 || sig as usize > SIGACTION_COUNT { return false; }
        self.table.lock()[(sig - 1) as usize].flags & SA_IMMUTABLE != 0
    }

    /// Linux do_sigaction core: validate, snapshot old, sanitize, install.
    /// # C: O(1) plus ignored-signal flush below.
    pub fn set_action(&self, sig: usize, act: Option<SaHandler>) -> Result<SaHandler, ()> {
        if sig == 0 || sig > SIGACTION_COUNT || act.is_some() && signum::is_unblockable(sig as u32) {
            return Err(());
        }
        let idx = sig - 1;
        let mut t = self.table.lock();
        // `do_sigaction`: `if (k->sa.sa_flags & SA_IMMUTABLE) return -EINVAL`.
        // A process forced to die on this signal must not be able to install a
        // handler for it and survive.
        if t[idx].flags & SA_IMMUTABLE != 0 { return Err(()); }
        let old = sanitize_action(t[idx]);
        if let Some(mut new) = act {
            new.flags = sanitize_flags(new.flags);
            new.mask  = sanitize_mask(new.mask);
            t[idx] = new;
        }
        Ok(old)
    }
}

impl Default for SigActions {
    fn default() -> Self { Self::new() }
}

fn sanitize_flags(flags: u64) -> u64 { flags & UAPI_SA_FLAGS }
fn sanitize_mask(mask: u64) -> u64 { mask & !UNBLOCKABLE_MASK }
fn sanitize_action(mut act: SaHandler) -> SaHandler {
    act.flags = sanitize_flags(act.flags);
    act.mask = sanitize_mask(act.mask);
    act
}

fn apply_sigprocmask(prior: u64, how: u64, set: u64) -> Result<u64, ()> {
    let new = match how {
        SIG_BLOCK   => prior | set,
        SIG_UNBLOCK => prior & !set,
        SIG_SETMASK => set,
        _           => return Err(()),
    };
    Ok(sanitize_mask(new))
}

fn ignores_signal(sig: usize, act: SaHandler) -> bool {
    crate::sigsend::handler_ignored(act.handler, sig as u32)
}

impl Task {
    /// Accept a signal in a kernel worker, including signals ignored by default.
    /// The worker consumes it from its pending set. # C: O(1)
    pub fn allow_signal(&self, sig: u32) -> Result<(), ()> {
        if !self.kernel_thread.load(Ordering::Acquire) || signum::bit_for(sig).is_none() {
            return Err(());
        }
        self.sigactions_ref().table.lock()[(sig - 1) as usize] =
            SaHandler { handler: SIG_KTHREAD, ..SaHandler::default() };
        Ok(())
    }

    /// Borrow the shared sighand table. # C: O(1)
    pub fn sigactions_ref(&self) -> &SigActions {
        // SAFETY: the Arc slot is replaced only before a child is scheduled; the shared table behind it is internally locked.
        unsafe { &*self.sigactions.get() }
    }

    /// Linux `refcount_read(&current->sighand->count) > 1` — whether another
    /// task shares this `sighand_struct`. `unshare(CLONE_SIGHAND|CLONE_VM)`
    /// rejects a caller whose table is shared (`check_unshare_flags`).
    /// # C: O(1)
    pub fn sigactions_shared(&self) -> bool {
        // SAFETY: reads the Arc slot's strong count only; the slot is replaced only before a child is scheduled, so no concurrent writer exists for a live task.
        Arc::strong_count(unsafe { &*self.sigactions.get() }) > 1
    }

    /// Clone the shared sighand pointer for CLONE_SIGHAND. # C: O(1)
    pub fn sigactions_arc(&self) -> Arc<SigActions> {
        // SAFETY: the Arc slot is stable for scheduled tasks; cloning only bumps the Arc refcount.
        unsafe { Arc::clone(&*self.sigactions.get()) }
    }

    /// Replace a not-yet-scheduled child's sighand pointer. # C: O(1)
    /// # SAFETY: caller must be the sole owner/mutator before runqueue publication.
    pub unsafe fn replace_sigactions(&self, new: Arc<SigActions>) {
        // SAFETY: caller guarantees child publication has not happened, so no concurrent readers can observe the slot replacement.
        unsafe { *self.sigactions.get() = new; }
    }

    /// Linux rt_sigaction work function after syscall copy-in. # C: O(N_threads)
    pub fn rt_sigaction(&self, sig: usize, act: Option<SaHandler>) -> Result<SaHandler, ()> {
        let old = self.sigactions_ref().set_action(sig, act)?;
        if act.map(|a| ignores_signal(sig, a)).unwrap_or(false) {
            self.flush_pending_signal_group(sig);
        }
        Ok(old)
    }

    /// Linux rt_sigprocmask work function after syscall copy-in. # C: O(1)
    pub fn rt_sigprocmask(&self, how: u64, set: Option<u64>) -> Result<u64, ()> {
        let prior = self.sigmask.load(Ordering::Acquire);
        if let Some(mask) = set {
            let new = apply_sigprocmask(prior, how, mask)?;
            self.set_current_blocked(new);
        }
        Ok(prior)
    }

    /// Linux `signal_pending(this task)`: the pending, unblocked signals the
    /// return path will actually act on. Linux drops SIG_IGN and SIG_DFL
    /// dispositions whose default action is Ignore/Continue at SEND time
    /// (`sig_ignored`), so a blocking syscall must not treat those as a reason
    /// to return EINTR — a raw `sigpending & !sigmask` makes e.g. a SIGWINCH
    /// resize interrupt every event loop. Unblockable signals always count.
    /// Lives on `Task` (not in kernel-only `live`) so every blocking path,
    /// hosted harness included, shares ONE definition of "deliverable".
    /// Every signal pending FOR this thread — Linux's `task->pending.signal |
    /// task->signal->shared_pending.signal`, the union `signal_pending()` and
    /// `dequeue_signal` both work over.
    ///
    /// THE accessor for "does this thread have a signal waiting". Reading the
    /// private word alone is a split source of truth: `kill(2)` posts into the
    /// process-wide set, so a blocking wait that consulted only `sigpending`
    /// stayed parked through a SIGTERM aimed at its process.
    /// # C: O(1)
    pub fn pending_signals(&self) -> u64 {
        self.sigpending.load(Ordering::Acquire) | self.thread_group.shared_pending()
    }

    /// # C: O(N_sig)
    pub fn deliverable_signals(&self) -> u64 {
        let pending = self.pending_signals();
        // SIGKILL/SIGSTOP are never blockable: Linux strips them from every
        // mask install (`__set_task_blocked` -> `sigdelsetmask`), so
        // `pending & ~blocked` inherently contains them. This kernel also has
        // raw `sigmask` writers, so the override is explicit here — the same
        // `(pending & !masked) | (pending & UNBLOCKABLE)` form
        // `signum::next_deliverable` uses. Without it the early-out below hid
        // a pending SIGKILL behind a full mask and a sleeper stayed unkillable.
        let unmasked = (pending & !self.sigmask.load(Ordering::Acquire))
            | (pending & UNBLOCKABLE_MASK);
        if unmasked == 0 { return 0; }
        let mut actionable = 0u64;
        for sig in 1..=SIGACTION_COUNT as u32 {
            let bit = 1u64 << (sig - 1);
            if unmasked & bit == 0 { continue; }
            let act = self.sigactions_ref().get(sig);
            let ignored = act.handler == SIG_IGN
                || act.handler == SIG_DFL
                   && matches!(signum::default_action(sig), DefaultAction::Ign | DefaultAction::Cont);
            if !ignored || signum::is_unblockable(sig) { actionable |= bit; }
        }
        actionable
    }

    /// Linux set_current_blocked for user-originated masks. # C: O(1)
    pub fn set_current_blocked(&self, mask: u64) {
        self.sigmask.store(sanitize_mask(mask), Ordering::Release);
        crate::exit_to_user::reconcile_signal(self);
    }

    /// Linux `sigsuspend`'s `saved_sigmask = blocked; set_current_blocked(new);
    /// set_restore_sigmask()`. Installs `new` as the live mask and arms the
    /// restore of the current one for whichever comes first: signal delivery
    /// (which folds the saved mask into the frame `rt_sigreturn` restores) or
    /// the syscall-return tail with no handler to run.
    /// # C: O(1)
    pub fn arm_saved_sigmask(&self, new: u64) {
        self.saved_sigmask.store(self.sigmask.load(Ordering::Acquire), Ordering::Release);
        self.set_current_blocked(new);
        self.restore_sigmask.store(true, Ordering::Release);
    }

    /// Linux `sigmask_to_save` + `clear_restore_sigmask`: the mask a signal
    /// frame must record, consuming the armed flag. Returns the saved
    /// (pre-`sigsuspend`) mask when one is armed, else the live mask — so
    /// `rt_sigreturn` always lands on the mask userspace expects.
    /// # C: O(1)
    pub fn sigmask_to_save(&self) -> u64 {
        if self.restore_sigmask.swap(false, Ordering::AcqRel) {
            self.saved_sigmask.load(Ordering::Acquire)
        } else {
            self.sigmask.load(Ordering::Acquire)
        }
    }

    /// Linux `restore_saved_sigmask`: put the pre-`sigsuspend` mask back when
    /// the return to userspace runs no handler. No-op once the flag has been
    /// consumed, so calling it on every syscall-return path is safe.
    /// # C: O(1)
    pub fn restore_saved_sigmask(&self) {
        if self.restore_sigmask.swap(false, Ordering::AcqRel) {
            self.set_current_blocked(self.saved_sigmask.load(Ordering::Acquire));
        }
    }

    /// Recorded alternate signal stack (`sigaltstack(2)`) as the policy module
    /// consumes it. Single reader-side owner of the three atomics, so
    /// `sigaltstack(2)` and signal delivery can't drift apart.
    /// # C: O(1)
    pub fn altstack(&self) -> crate::sigaltstack::AltStack {
        crate::sigaltstack::AltStack {
            sp:    self.sigaltstack_sp.load(Ordering::Acquire),
            size:  self.sigaltstack_size.load(Ordering::Acquire),
            flags: self.sigaltstack_flags.load(Ordering::Acquire) as i32,
        }
    }

    /// Store a new alternate signal stack. # C: O(1)
    pub fn set_altstack(&self, a: crate::sigaltstack::AltStack) {
        self.sigaltstack_sp.store(a.sp, Ordering::Release);
        self.sigaltstack_size.store(a.size, Ordering::Release);
        self.sigaltstack_flags.store(a.flags as u32, Ordering::Release);
    }

    /// Clear a newly ignored signal from this thread group. # C: O(N_threads)
    pub fn flush_pending_signal_group(&self, sig: usize) {
        self.flush_pending_signal_shared(sig);
        let tgid = self.tgid.load(Ordering::Acquire);
        for task in crate::registry::thread_group(tgid) {
            if task.tid != self.tid { task.flush_pending_signal(sig); }
        }
    }

    /// Discard selected thread-directed deliveries. # C: O(mask population + discarded)
    pub(crate) fn flush_private_mask(&self, mask: u64) {
        crate::sigqueue::flush_pending_mask(&self.sigqueue, self.sigpending.bits(), mask);
    }

    /// Clear one pending signal and its queued payloads. # C: O(1)
    pub fn flush_pending_signal(&self, sig: usize) {
        if let Some(bit) = crate::signum::bit_for(sig as u32) {
            self.flush_private_mask(bit);
        }
    }

    /// `flush_sigqueue_mask` over BOTH pending sets this thread can see — its
    /// own private one and the PROCESS-wide shared one. A process-directed
    /// signal (`kill(2)`, a POSIX timer, `do_notify_parent`'s SIGCHLD) lands in
    /// the shared set, so clearing only the private one leaves it pending; that
    /// is the shape of the `wait4` post-reap SIGCHLD drop, which exists so a
    /// handler cannot fire after the last zombie is already gone.
    /// # C: O(1)
    pub fn flush_pending_signal_shared(&self, sig: usize) {
        self.flush_pending_signal(sig);
        if let Some(bit) = crate::signum::bit_for(sig as u32) {
            self.thread_group.flush_shared_mask(bit);
        }
    }


    /// Soft `RLIMIT_NOFILE` — the per-task fd ceiling the fd-alloc path
    /// enforces (Linux `rlimit(RLIMIT_NOFILE)`); fd installs beyond it
    /// → EMFILE. Source for every `FdTable::alloc_limit` call site.
    /// # C: O(1)
    pub fn nofile_soft(&self) -> usize {
        self.rlimit(crate::rlimit::rlim::NOFILE).0 as usize
    }

    /// Linux `atomic_read(&p->seccomp.filter_count)` — the installed cBPF
    /// program count `/proc/<pid>/status`'s `Seccomp_filters` reports. Reads
    /// the ONE chain `seccomp(2)` appends to; no shadow counter exists to
    /// disagree with it. # C: O(1)
    pub fn seccomp_filter_count(&self) -> usize {
        self.security.seccomp_filters.lock().len()
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_sigaction_sanitizes_flags_and_mask() {
        let sa = SigActions::new();
        let input = SaHandler { handler: 0x1234, flags: u64::MAX, restorer: 0x5678, mask: u64::MAX };
        assert_eq!(sa.set_action(Signum::Sigusr1 as usize, Some(input)), Ok(SaHandler::default()));
        let got = sa.get(Signum::Sigusr1 as u32);
        assert_eq!(got.flags, UAPI_SA_FLAGS);
        assert_eq!(got.mask & UNBLOCKABLE_MASK, 0);
    }

    #[test]
    fn rt_sigaction_rejects_catching_unblockable_signals() {
        let sa = SigActions::new();
        let input = SaHandler { handler: 0x1234, flags: 0, restorer: 0, mask: 0 };
        assert_eq!(sa.set_action(Signum::Sigkill as usize, Some(input)), Err(()));
        assert_eq!(sa.set_action(Signum::Sigstop as usize, Some(input)), Err(()));
        assert_eq!(sa.set_action(Signum::Sigkill as usize, None), Ok(SaHandler::default()));
    }

    #[test]
    fn rt_sigprocmask_ignores_how_when_set_is_null() {
        let prior = Signum::Sigusr1.bit();
        assert_eq!(Ok(prior), sigprocmask_snapshot(prior, 999, None));
    }

    #[test]
    fn rt_sigprocmask_rejects_bad_how_when_set_exists() {
        let prior = Signum::Sigusr1.bit();
        assert_eq!(Err(()), sigprocmask_snapshot(prior, 999, Some(Signum::Sigusr2.bit())));
    }

    #[test]
    fn rt_sigprocmask_applies_block_unblock_and_setmask() {
        let usr1 = Signum::Sigusr1.bit();
        let usr2 = Signum::Sigusr2.bit();
        assert_eq!(Ok(usr1 | usr2), sigprocmask_snapshot(usr1, SIG_BLOCK, Some(usr2)));
        assert_eq!(Ok(usr1), sigprocmask_snapshot(usr1 | usr2, SIG_UNBLOCK, Some(usr2)));
        assert_eq!(Ok(usr2), sigprocmask_snapshot(usr1, SIG_SETMASK, Some(usr2)));
    }

    #[test]
    fn rt_sigprocmask_strips_unblockable_signals() {
        let set = Signum::Sigusr1.bit() | Signum::Sigkill.bit() | Signum::Sigstop.bit();
        assert_eq!(Ok(Signum::Sigusr1.bit()), sigprocmask_snapshot(0, SIG_SETMASK, Some(set)));
    }

    #[test]
    fn set_current_blocked_strips_unblockable_signals() {
        assert_eq!(Signum::Sigusr2.bit(), sanitize_mask(Signum::Sigusr2.bit() | UNBLOCKABLE_MASK));
    }

    fn sigprocmask_snapshot(prior: u64, how: u64, set: Option<u64>) -> Result<u64, ()> {
        match set {
            Some(mask) => apply_sigprocmask(prior, how, mask),
            None => Ok(prior),
        }
    }
}
