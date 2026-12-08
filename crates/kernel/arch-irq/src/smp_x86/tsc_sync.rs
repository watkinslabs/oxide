// AP bring-up TSC synchronization (`20§12.4`): the CPU coming up runs the
// target side; the first online CPU runs the source side from the
// call-function queue.

/// TSC synchronization of this CPU against the first online CPU, which
/// runs the source side from the call-function queue. The topology owner
/// publishes one package, so that CPU is also this CPU's package sibling.
/// # C: O(warp-test window)
/// # Ctx: AP bring-up, IRQs masked, before `mark_online`
pub(super) fn target(cpu: u32) {
    let online = ::cpu::smp::online_cpumask();
    let Some(first) = (0..::cpu::MAX_CPUS).find(|&c| online.contains(c)).map(|c| c as u32) else { return };
    hal_x86_64::clocksource::smp::sync_target(cpu, Some(first), |arg| {
        let _ = crate::call_fn::call_single_async(first, hal::smp_call::CallKind::TscSyncSource, arg);
    });
}
