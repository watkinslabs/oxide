//! Scheduler-installed bridges for callback invocation (`06§3.5`): raising
//! RCU core processing, and running sleepable post-grace work in process
//! context (Linux `queue_rcu_work`). Callbacks themselves run in RCU softirq
//! context and must not sleep; a release that may block (final `dput`/`iput`,
//! mount or namespace teardown, `vfree`) is queued with [`queue_rcu_work`].

use core::sync::atomic::{AtomicPtr, Ordering};

use alloc::boxed::Box;

use super::RcuCallback;

type InvokeFn = fn();
type WorkFn = fn(RcuCallback);

static INVOKE_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static WORK_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install RCU core processing once the scheduler can run it: `invoke` raises
/// RCU softirq on the calling CPU; `work` hands a sleepable callback to a
/// process-context worker. Boot, once, after the workers exist.
/// # C: O(1)
pub fn set_core_hooks(invoke: InvokeFn, work: WorkFn) {
    WORK_HOOK.store(work as *mut (), Ordering::Release);
    INVOKE_HOOK.store(invoke as *mut (), Ordering::Release);
}

/// Request RCU core processing (Linux `invoke_rcu_core`). Before the softirq
/// is registered (hosted tests, early boot) the caller is the only context
/// that can run the core, so it runs inline, unthrottled.
/// # C: O(1), or O(ready callbacks) before registration
/// # Ctx: process
pub(super) fn invoke_rcu_core() {
    let hook = INVOKE_HOOK.load(Ordering::Acquire);
    if hook.is_null() {
        let _ = super::drain::rcu_core(&super::batch::Unthrottled);
        return;
    }
    // SAFETY: installed from an `InvokeFn` by set_core_hooks; resident code.
    let f: InvokeFn = unsafe { core::mem::transmute(hook) };
    f();
}

fn run_in_process_context(f: RcuCallback) {
    let hook = WORK_HOOK.load(Ordering::Acquire);
    if hook.is_null() { f(); return; }
    // SAFETY: installed from a `WorkFn` by set_core_hooks; resident code.
    let queue: WorkFn = unsafe { core::mem::transmute(hook) };
    queue(f);
}

/// Run `f` in process context after a full grace period (Linux
/// `queue_rcu_work`). The RCU callback only hands `f` to a worker, so `f` may
/// sleep. Before the workers exist it runs where the callback runs.
/// # C: O(1)
/// # Ctx: any; lock-free enqueue
pub fn queue_rcu_work(f: RcuCallback) {
    super::call_rcu(Box::new(move || run_in_process_context(f)));
}

/// Hosted-test reset. # C: O(1)
#[cfg(any(test, feature = "hosted"))]
pub(super) fn reset() {
    INVOKE_HOOK.store(core::ptr::null_mut(), Ordering::Release);
    WORK_HOOK.store(core::ptr::null_mut(), Ordering::Release);
}
