use super::*;
use super::batch::{self, Batch, CoreEnv};

/// Advance the grace-period state machine one step (caller holds STATE).
/// Completes an in-flight period only after every online CPU quiesces, then
/// opens another only when a future period is needed: a waiting callback
/// whose target is past the completed sequence, unsorted published
/// callbacks, or a synchronous waiter's request. Callbacks whose period has
/// already elapsed need invocation, not another period.
fn advance_locked(st: &mut DrainState) -> bool {
    let mask = online();
    let mut advanced = false;
    if st.active {
        if all_quiesced(&st.snap, mask) {
            GP_SEQ.fetch_add(1, Ordering::AcqRel);
            st.active = false;
            advanced = true;
        }
    }
    let seq = GP_SEQ.load(Ordering::Acquire);
    if !st.active && (st.waiting.iter().any(|(target, _)| *target > seq) || incoming_queued()
        || seq < GP_REQUESTED.load(Ordering::Acquire)) {
        for c in 0..MAX_CPUS {
            st.snap[c] = CPU_QS[c].0.load(Ordering::Acquire);
        }
        st.active = true;
    }
    GP_ACTIVE.store(st.active, Ordering::Release);
    advanced
}

/// Callbacks published but not yet pulled into the drain state.
fn incoming_queued() -> bool {
    INCOMING.iter().any(|i| !i.head.load(Ordering::Acquire).is_null())
}

/// One grace-period machine step, independent of callback invocation: a
/// callback that sleeps, or a drainer preempted while running callbacks, must
/// not hold every grace period (and every `synchronize_rcu`) behind it. Never
/// runs a callback. Returns true when a period completed.
/// # C: O(MAX_CPUS)
/// # Ctx: any; never blocks
pub(super) fn advance_gp() -> bool {
    let advanced = match STATE.try_lock() {
        Some(mut st) => advance_locked(&mut st),
        None => false,
    };
    if advanced { notify_waiters(); }
    advanced
}

/// RCU core processing (Linux `rcu_core`): advance the grace machine, move
/// callbacks whose period has elapsed to the done list, and invoke at most one
/// throttled batch of them (Linux `rcu_do_batch`). One invoker at a time, so
/// a barrier marker runs after every callback entrained before it. Callbacks
/// run with no RCU lock held and must not sleep (`queue_rcu_work` for those
/// that may). Returns true while elapsed callbacks remain: the caller raises
/// core processing again.
/// # C: O(waiting) + O(batch)
/// # Ctx: RCU softirq; never blocks on a lock
pub fn rcu_core<E: CoreEnv>(env: &E) -> bool {
    advance_gp();
    if DRAIN_ACTIVE.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return false;
    }
    INVOKE_SEQ.fetch_add(1, Ordering::AcqRel);
    let _run = DrainRun;
    let Some((ready, completed)) = collect_ready() else { return false };
    let batch = Batch::new(batch::limit(), ready, env.now_ns());
    let mut count = 0;
    loop {
        let next = DONE.lock().pop_front();
        let Some(f) = next else { break };
        f();
        PENDING.fetch_sub(1, Ordering::AcqRel);
        INVOKED.fetch_add(1, Ordering::AcqRel);
        count += 1;
        if batch.stop(count, env) { break; }
    }
    batch::note_pass_end(PENDING.load(Ordering::Acquire));
    // Waiters wait for a grace period or for a barrier marker (which wakes
    // them itself); invoking ordinary callbacks changes neither.
    if completed { notify_waiters(); }
    !DONE.lock().is_empty()
}

/// Pull published callbacks, advance the machine, and append every elapsed
/// callback to `DONE` in queue order; returns the done length and whether a
/// period completed. `None` when the drain state is busy or
/// a barrier marker is mid-install (a later pass picks them up). Caller is
/// the sole invoker. # C: O(waiting)
fn collect_ready() -> Option<(usize, bool)> {
    let mut st = STATE.try_lock()?;
    // Pull sealed work before current-generation work. A barrier marker is
    // therefore behind every callback it sealed, while later callbacks may
    // keep arriving on the current generation.
    let install = BARRIER_INSTALL.load(Ordering::Acquire);
    if install & 1 != 0 { return None; }
    let generation = INCOMING_GENERATION.load(Ordering::Acquire);
    if BARRIER_INSTALL.load(Ordering::Acquire) != install { return None; }
    drain_incoming(&INCOMING[(generation ^ 1) & 1], &mut st.waiting);
    drain_incoming(&INCOMING[generation & 1], &mut st.waiting);
    let completed = advance_locked(&mut st);
    let seq = GP_SEQ.load(Ordering::Acquire);
    let mut waiting = core::mem::take(&mut st.waiting);
    let mut done = DONE.lock();
    for (target, f) in waiting.drain(..) {
        if target <= seq { done.push_back(f); } else { st.waiting.push((target, f)); }
    }
    Some((done.len(), completed))
}

