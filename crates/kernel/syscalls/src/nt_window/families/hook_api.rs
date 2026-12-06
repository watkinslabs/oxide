//! Hook registry access. The registry is the canonical owner; this module
//! resolves the caller and enters the procedure the walk names.
use super::super::*;
use ipc::win32_hook::{ChainLease, Hook, HookError, HookRequest, HookScope, HookThread, EVENT_MIN};

/// Desktop-wide hook registry, one per launch as the desktop is.
static HOOKS: Spinlock<super::hook_state::State, GuiLockClass> =
    Spinlock::new(super::hook_state::State::new());

/// Completion routes back to the announcing thread's saved notification.

/// Process one thread belongs to, for the same-process module rule.
/// # C: O(N_tasks)
pub(crate) fn hook_thread_process(thread: u64) -> Option<u64> {
    let tid = u32::try_from(thread).ok()?;
    sched::registry::lookup(tid).map(|task| task.thread_group.leader_pid().tid as u64)
}

/// Install one admitted hook. # C: O(N_threads + N_hooks)
pub(crate) fn hook_install(scope: HookScope, request: &HookRequest<'_>) -> Result<u32, HookError> {
    HOOKS.lock().registry.install(scope, request)
}

/// Remove one hook by handle. # C: O(N_threads + N_hooks)
pub(crate) fn hook_remove(handle: u32) -> Result<(), HookError> { HOOKS.lock().registry.remove(handle).map(|_| ()) }

/// Remove the calling thread's hook with one identifier and procedure.
/// # C: O(N_threads + N_hooks)
pub(crate) fn hook_remove_by_proc(thread: u64, id: i32, proc_address: u64) -> Result<(), HookError> {
    HOOKS.lock().registry.remove_by_proc(thread, id, proc_address).map(|_| ())
}

/// One installed hook by its handle. # C: O(N_threads + N_hooks)
pub(crate) fn hook_by_handle(handle: u32) -> Option<Hook> { HOOKS.lock().registry.get(handle).cloned() }

/// Count of hooks one thread would run in a chain. # C: O(N_threads + N_hooks)
pub(crate) fn hook_chain_count(id: i32, caller: HookThread) -> usize { HOOKS.lock().registry.chain_count(id, caller) }

/// Hook `handle`'s procedure starts on `thread`; `false` when it cannot be
/// recorded. # C: O(1) amortised
pub(crate) fn hook_enter(thread: u64, handle: u32) -> bool { HOOKS.lock().enter(thread, handle) }

/// The innermost hook procedure running on `thread` returned. # C: O(N_running)
pub(crate) fn hook_leave(thread: u64) { HOOKS.lock().leave(thread); }

/// The hook that follows the one `caller` is running now, in the same
/// chain, and whether the running one is Unicode. CallNextHookEx names a
/// hook handle, but the walk continues from the running hook whatever it
/// names (NULL included). # C: O(N_running + N_threads + N_hooks)
pub(crate) fn hook_next(caller: HookThread) -> Option<(Hook, bool)> {
    let state = HOOKS.lock();
    let current = state.running(caller.thread)?;
    let registry = &state.registry;
    let hook = registry.get(current)?;
    let (id, event, unicode) = (hook.id, hook.event_min, hook.unicode);
    let next = registry.next_hook(id, Some(current), caller, event)?;
    registry.get(next.handle).cloned().map(|next| (next, unicode))
}

/// Open one window-hook chain walk: the first hook the caller runs for `id`,
/// with the chain retained so a hook removed mid-walk stays a valid cursor
/// until `hook_finish_chain`. `None` when no hook runs. # C: O(N_threads + N_hooks)
pub(crate) fn hook_start_chain(id: i32, caller: HookThread) -> Option<(Hook, ChainLease)> {
    let mut state = HOOKS.lock();
    let first = state.registry.next_hook(id, None, caller, EVENT_MIN)?;
    let hook = state.registry.get(first.handle)?.clone();
    let lease = state.registry.hold_chain(id, caller).ok()?;
    Some((hook, lease))
}

/// Close a walk `hook_start_chain` opened. # C: O(N_threads + N_hooks)
pub(crate) fn hook_finish_chain(lease: ChainLease) { HOOKS.lock().registry.release_chain(lease); }

/// Announce one accessibility event into the WinEvent chain. The procedure
/// takes its hook handle, the event, the window, the two identifiers, the
/// announcing thread and the time it happened. The chain is leased for the
/// whole walk, so a hook removed by a procedure is skipped, not freed under
/// it. # C: O(N_hooks) plus the callbacks; # Sleeps: yes
pub(crate) fn hook_notify_win_event(event: u32, hwnd: u64, object_id: i32, child_id: i32, caller: HookThread) -> u64 {
    let notification = super::hook_event::Notification { event, hwnd, object_id, child_id,
        thread: caller.thread as u32, time: 0 };
    let Some(token) = HOOKS.lock().begin(caller, notification) else { return 0; };
    loop {
        let step = HOOKS.lock().step(token, caller.thread);
        let Some(super::hook_state::Step::Call(hook, mut notification)) = step else { return 0; };
        notification.time = timekeeper::monotonic_ns().saturating_div(1_000_000) as u32;
        if hook.flags & ipc::win32_hook::WINEVENT_INCONTEXT == 0 { let _ = super::super::send::post_event(hook, notification); }
        else { let _ = super::hook_event::call(&hook, notification); }
    }
}

/// Drop every hook an exiting thread installed or targeted. # C: O(N_threads + N_hooks)
pub(crate) fn hook_forget_thread(thread: u64) { HOOKS.lock().forget_thread(thread); }

/// Deliver one copied queued event; registration removal does not revoke queued data.
/// # C: O(module path); # Sleeps: usercopy
pub(crate) fn hook_deliver_queued(hook: &Hook, notification: super::HookNotification) -> u64 {
    super::hook_event::call(hook, notification)
}
