// Scheduler deadline → this CPU's clockevent device. x86: the LAPIC owner
// (`clockevent`). aarch64: the generic-timer device's `set_next_event` —
// remaining interval converted at the counter rate, added to CNTVCT.

/// Arm the aarch64 virtual timer for `deadline_ns` (CLOCK_MONOTONIC).
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
fn program_cntv(deadline_ns: u64) -> bool {
    use hal::TimerOps;
    let khz = hal_aarch64::cntfrq_khz();
    if khz == 0 { return false; }
    let delta = deadline_ns.saturating_sub(hal_aarch64::ArmTimerOps::monotonic_ns().0);
    let ticks = crate::clockevent::choose::ns_to_ticks(delta, khz as u64 * 1000,
        crate::clockevent::choose::MIN_DELTA as u64, u64::MAX);
    // SAFETY: this CPU owns CNTV_CVAL/CTL and INTID 27 is enabled during timer bring-up.
    unsafe { hal_aarch64::timer::set_next_event(ticks); }
    true
}

fn program(deadline_ns: u64) -> bool {
    // The tick-device owner chose the LAPIC mode (`20§12`).
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    return crate::clockevent::program(deadline_ns);
    #[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
    return program_cntv(deadline_ns);
    #[cfg(not(target_os = "oxide-kernel"))]
    { let _ = deadline_ns; return false; }
}

/// Connect scheduler deadline ownership to this CPU's timer hardware. # C: O(1)
pub fn install() {
    #[cfg(target_os = "oxide-kernel")]
    sched::timers::install_deadline_programmer(program);
    #[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
    start_arm_clockevent(crate::gic::gicr_base());
}

/// Bring this CPU's registered virtual timer online before it can schedule.
/// # C: O(deadline selection)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub(crate) fn start_arm_clockevent(gicr: u64) {
    use crate::gicdef::{GICR_ISENABLER0, GICR_SGI_OFFSET};
    assert_ne!(gicr, 0, "missing clockevent redistributor");
    let enabled = (gicr + GICR_SGI_OFFSET + GICR_ISENABLER0 as u64) as *const u32;
    // SAFETY: CPU bring-up supplies this PE's mapped redistributor after private IRQ setup.
    let enabled = unsafe { enabled.read_volatile() };
    assert!(start_clockevent(enabled, || program(sched::timers::next_interrupt_deadline())),
        "virtual timer PPI or first scheduler deadline unavailable");
}

#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
fn start_clockevent(enabled: u32, arm: impl FnOnce() -> bool) -> bool {
    enabled & (1 << crate::gicdef::CNTV_PPI) != 0 && arm()
}

// `rearm` used to do two unrelated jobs at once, and because they have
// different CPU scoping, every caller got one of them wrong:
//
//   * arming the next one-shot is PER-CPU — `program` writes THIS CPU's own
//     timer hardware (LAPIC TSC-deadline / CNTV_CVAL), so every CPU must do it
//     for its own running task;
//   * servicing due POSIX wall timers is GLOBAL — one shared queue behind one
//     try-lock, so exactly one CPU should do it.
//
// x86 called the combined `rearm` on every CPU (so the global half ran N
// times); aarch64 called it only on the BSP (so its APs never armed a deadline
// at all, and a task running on an AP got no one-shot). Splitting the two lets
// each dispatcher scope each half correctly, and makes the two dispatchers
// state the SAME policy — which is the duplicated-policy defect in
// `skizm.md` 3.2.

/// Arm THIS CPU's next accounting/deadline interrupt. Every CPU, every tick.
/// # C: O(1)
/// # Ctx: timer IRQ
pub fn rearm_local() {
    #[cfg(target_os = "oxide-kernel")]
    program(sched::timers::next_interrupt_deadline());
}

/// Service due POSIX wall timers. Global queue — the timekeeping CPU only.
/// # C: O(N) when due
/// # Ctx: timer IRQ
pub fn service_wall_timers() {
    #[cfg(target_os = "oxide-kernel")]
    sched::timers::wall_timer_interrupt();
}

/// Wake every blocking wait whose timeout has expired — Linux
/// `__hrtimer_run_queues`, driven from the same interrupt that armed it. Every
/// CPU, every tick: each expiry is taken under the queue lock, so a waiter is
/// woken exactly once however many CPUs reach here. This must run BEFORE
/// `rearm_local` so the deadline it programs is the next UNSERVICED one.
/// # C: O(due)
/// # Ctx: timer IRQ
pub fn service_wait_deadlines() {
    #[cfg(target_os = "oxide-kernel")]
    sched::hrtimeout::expire_now();
    // Same interrupt, same reason: a throttled deadline entity whose next
    // period has started is replenished and returned to the ready set here, so
    // its budget resumes at the instant the period begins.
    #[cfg(target_os = "oxide-kernel")]
    sched::deadline::live::expire_throttled_now();
    // rseq grants have a microsecond expiry, so they share the one-shot timer
    // instead of inheriting the coarse scheduler tick.
    #[cfg(target_os = "oxide-kernel")]
    sched::rseq::slice_timer_expired();
}

#[cfg(test)]
mod tests {
    #[test]
    fn virtual_timer_requires_its_local_ppi_and_an_accepted_deadline() {
        use super::start_clockevent;
        assert!(!start_clockevent(3, || panic!("armed disabled boot CPU timer")));
        let enabled = 3 | (1 << crate::gicdef::CNTV_PPI);
        assert!(!start_clockevent(enabled, || false));
        assert!(start_clockevent(enabled, || true));
    }
}
