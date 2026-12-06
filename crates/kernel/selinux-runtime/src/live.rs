// The live security server: who holds each piece of state, and how a reader
// reaches it without waiting on anyone.
//
//   policy  — `PolicyTables` + its SID table, published through one RCU
//             pointer. Readers dereference it inside an RCU read-side section
//             and never wait; a writer builds a replacement, swaps the pointer,
//             waits one grace period, then frees the old one.
//   SID table — shared by the policy versions a boolean commit produces,
//             mutated under its own spinlock; allocation inside it is
//             fallible, never a sleep.
//   cache   — one global decision cache under a spinlock; a decision computed
//             against a replaced policy carries an older sequence number and
//             the cache refuses it.
//   state   — enforcement and load counters under a spinlock, copied out.
//
// No reader holds one of these locks while taking another, and no lock is
// held across caller code, so every wait in a check is on a holder that
// cannot be preempted.

#![allow(unsafe_code)]

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use selinux::avc::Avc;
use selinux::server::AVC_SLOTS_LOG2;
use selinux::sidtab::Sidtab;
use selinux::{BootConfig, Engine, PolicyTables, SecurityState};
use sync::{RcuReadGuard, SecurityPolicy, Spinlock};

/// A policy SID table and the lock its allocations take.
pub(crate) type SidtabLock = Spinlock<Sidtab, SecurityPolicy>;

/// One published policy version.
pub(crate) struct LivePolicy {
    pub(crate) tables: PolicyTables,
    pub(crate) sidtab: Arc<SidtabLock>,
}

/// The published policy; null until the first load.
static POLICY: AtomicPtr<LivePolicy> = AtomicPtr::new(core::ptr::null_mut());

/// Enforcement and load state. Readers copy it out.
static STATE: Spinlock<SecurityState, SecurityPolicy> =
    Spinlock::new(SecurityState::new(BootConfig { enabled: false, enforcing: None }));

/// The decision cache; built at install.
static AVC: Spinlock<Option<Avc>, SecurityPolicy> = Spinlock::new(None);

static INSTALL_CLAIMED: AtomicBool = AtomicBool::new(false);
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Install the security server for this boot. # C: O(cache slots)
///
/// Called once, before any check can run. A second call is refused: it would
/// discard a loaded policy.
pub fn install(boot: BootConfig) -> bool {
    if INSTALL_CLAIMED.swap(true, Ordering::AcqRel) { return false; }
    let avc = Avc::new(AVC_SLOTS_LOG2);
    *AVC.lock() = Some(avc);
    *STATE.lock() = SecurityState::new(boot);
    INSTALLED.store(true, Ordering::Release);
    true
}

/// Whether the server has been installed. # C: O(1)
pub fn installed() -> bool { INSTALLED.load(Ordering::Acquire) }

/// Whether the module runs and has a policy loaded. # C: O(1)
///
/// A caller that only needs to know whether to bother asking uses this; it is
/// not a permission answer and must never be used as one.
pub fn active() -> bool { installed() && state().consults_policy() }

/// Return the policy generation for object-label caches. # C: O(1)
pub fn policy_seq() -> u32 { if installed() { state().seqno } else { 0 } }

/// Enforcement and load state, when installed. # C: O(1)
pub fn security_state() -> Option<selinux::SecurityState> { installed().then(state) }

/// Change the enforcement mode. `None` when not installed. # C: O(1)
pub fn set_enforcing(mode: selinux::Enforcing) -> Option<selinux::Result<()>> {
    installed().then(|| update_state(|s| s.set_enforcing(mode)))
}

/// Snapshot of the enforcement and load state. # C: O(1)
pub(crate) fn state() -> SecurityState { *STATE.lock() }

/// Apply `f` to the enforcement and load state. # C: O(1)
pub(crate) fn update_state<R>(f: impl FnOnce(&mut SecurityState) -> R) -> R { f(&mut STATE.lock()) }

/// Run `f` against the decision cache. # C: O(f)
pub(crate) fn with_avc<R>(f: impl FnOnce(&mut Avc) -> R) -> R {
    let mut slot = AVC.lock();
    let avc = slot.get_or_insert_with(|| Avc::new(AVC_SLOTS_LOG2));
    f(avc)
}

/// A reader's view of the server: an RCU read-side section.
///
/// Everything it hands out lives at most as long as the section; the policy
/// version it dereferences cannot be freed until the section ends.
pub struct Live { _rcu: RcuReadGuard }

impl Live {
    fn current(&self) -> Option<&LivePolicy> {
        let p = POLICY.load(Ordering::Acquire);
        // SAFETY: Live::current dereferences the RCU-published POLICY inside
        // the read-side section this Live holds; a replaced version is freed
        // only by `Retired::retire` after a full grace period.
        if p.is_null() { None } else { Some(unsafe { &*p }) }
    }
}

impl Engine for Live {
    fn state(&self) -> SecurityState { state() }

    fn tables(&self) -> Option<&PolicyTables> { self.current().map(|p| &p.tables) }

    fn with_policy<R>(&self, f: impl FnOnce(&PolicyTables, &mut Sidtab) -> R) -> Option<R> {
        let p = self.current()?;
        let mut sidtab = p.sidtab.lock();
        Some(f(&p.tables, &mut sidtab))
    }

    fn with_avc<R>(&self, f: impl FnOnce(&mut Avc) -> R) -> R { with_avc(f) }
}

/// Run `f` against the live server, if it is installed. # C: O(f)
///
/// `f` runs inside an RCU read-side section: preemption is off and it must not
/// sleep. It never waits on a policy load.
pub fn with<R>(f: impl FnOnce(&Live) -> R) -> Option<R> {
    if !installed() { return None; }
    let live = Live { _rcu: sync::rcu_read_lock() };
    Some(f(&live))
}

/// The writer's own view of the published policy. # C: O(1)
///
/// Only a holder of the one `PolicyWriter` calls this; only that holder
/// replaces or frees a version, so the reference stays valid for the borrow
/// without a read-side section.
pub(crate) fn current_protected(_writer: &crate::writer::PolicyWriter) -> Option<&LivePolicy> {
    let p = POLICY.load(Ordering::Acquire);
    // SAFETY: current_protected is reached only through the unique
    // PolicyWriter borrow; every free of a POLICY version happens through
    // that same writer, so none can occur while this borrow lives.
    if p.is_null() { None } else { Some(unsafe { &*p }) }
}

/// A replaced policy version still visible to pre-existing readers.
#[must_use = "a replaced policy is freed only by retire()"]
pub(crate) struct Retired(*mut LivePolicy);

impl Retired {
    /// Wait one grace period, then free the version. # Sleeps: y # C: O(grace)
    pub(crate) fn retire(self) {
        if self.0.is_null() { return; }
        sync::synchronize_rcu();
        // SAFETY: Retired::retire owns the pointer `publish` swapped out of
        // POLICY; after synchronize_rcu no read-side section that could have
        // loaded it remains, so the Box is reclaimed exactly once.
        drop(unsafe { Box::from_raw(self.0) });
    }
}

/// Make `next` the published policy. # C: O(1)
///
/// Callers that replace a policy hold the old version's SID-table lock across
/// this, with the table frozen, so no SID is allocated in it after readers can
/// already see its replacement.
pub(crate) fn publish(_writer: &crate::writer::PolicyWriter, next: LivePolicy) -> Retired {
    Retired(POLICY.swap(Box::into_raw(Box::new(next)), Ordering::AcqRel))
}
