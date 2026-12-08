use super::regs::{read_register, write_register, wrmsr, REG_LVT_TIMER, REG_TIMER_CUR, REG_TIMER_DIV, REG_TIMER_INIT};
use crate::lapic_shutdown::{timer_stop_register, TimerStopRegister};

const TIMER_VECTOR: u32 = hal_x86_64::VEC_TIMER as u32;
const LVT_MODE_DEADLINE: u32 = 2 << 17;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const LVT_MODE_PERIODIC: u32 = 1 << 17;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const LVT_MODE_MASK: u32 = 3 << 17;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const LVT_MASKED: u32 = 1 << 16;
use hal_x86_64::msr::IA32_TSC_DEADLINE;

/// Disarm the LAPIC timer through the register for its current LVT mode.
///
/// Linux's `lapic_timer_shutdown()` clears `IA32_TSC_DEADLINE` after the
/// LVT has entered deadline mode; it must not write the Initial Count
/// register in that state.  QEMU/KVM reports that invalid transition as #GP.
/// # SAFETY: `enable` ran; LAPIC mapped Device-attr.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn timer_disarm() {
    // SAFETY: caller owns this enabled LAPIC timer register transition.
    let Some(lvt) = (unsafe { read_register(REG_LVT_TIMER) }) else { return };
    match timer_stop_register(lvt) {
        TimerStopRegister::InitialCount => {
            // SAFETY: non-deadline LVT modes stop through TMICT.
            let _ = unsafe { write_register(REG_TIMER_INIT, 0) };
        }
        TimerStopRegister::TscDeadline => {
            // SAFETY: deadline LVT mode stops through its paired deadline MSR.
            unsafe { wrmsr(IA32_TSC_DEADLINE, 0) };
        }
    }
}

/// Arm the TSC deadline `cycles` TSC cycles after now: the deadline
/// device's `set_next_event`. No fence: the compare is CPU-local.
/// # SAFETY: this CPU's LVT timer is in TSC-deadline mode (`timer_deadline_mode`).
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn timer_next_deadline(cycles: u64) {
    let target = hal_x86_64::clocksource::hw::tsc().wrapping_add(cycles);
    // SAFETY: per fn contract — deadline mode makes the MSR the timer compare.
    unsafe { wrmsr(IA32_TSC_DEADLINE, target) };
}

/// Configure the LAPIC timer in periodic mode unmasked at vector
/// 0x40. Caller must have wired IDT[0x40] to an IRQ stub (the
/// default `install_default_idt` does) and must `sti` afterwards
/// to actually receive ticks.
///
/// # SAFETY: `enable` has run; LAPIC is mapped + software-enabled.
/// # C: O(1)
/// # Ctx: pre-init, IRQ-off, single-CPU
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn timer_periodic(initial_count: u32) -> bool {
    // SAFETY: caller owns this enabled LAPIC timer register transition.
    unsafe { write_register(REG_TIMER_DIV, 0b1011)
        && write_register(REG_LVT_TIMER, TIMER_VECTOR | LVT_MODE_PERIODIC)
        && write_register(REG_TIMER_INIT, initial_count) }
}

/// Whether this CPU's LAPIC timer already runs periodic, unmasked, on the
/// timer vector — rewriting TMICT would restart the period. # C: O(1)
/// # SAFETY: LAPIC is enabled on this CPU.
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn timer_is_periodic() -> bool {
    // SAFETY: per fn contract — read of this CPU's enabled LVT timer register.
    matches!(unsafe { read_register(REG_LVT_TIMER) },
        Some(v) if v & (0xff | LVT_MODE_MASK | LVT_MASKED) == TIMER_VECTOR | LVT_MODE_PERIODIC)
}

/// Select TSC-deadline delivery for this CPU's installed timer vector. # C: O(1)
/// # SAFETY: LAPIC is enabled and caller owns this CPU's timer LVT.
/// # Ctx: local CPU, IRQ-off or timer IRQ
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn timer_deadline_mode() -> bool {
    // Without TSC-deadline the mode field value is reserved: x2APIC #GPs the
    // LVT write. The periodic tick is the clock event then (`20§12`).
    if !hal_x86_64::cpucaps::has(hal_x86_64::cpucaps::feature::TSC_DEADLINE_TIMER) { return false; }
    // Linux writes LVTT first when entering deadline mode.  TMICT is ignored
    // in this mode and must not be touched again after the transition.
    // SAFETY: caller owns this enabled LAPIC timer register transition.
    if !unsafe { write_register(REG_LVT_TIMER, TIMER_VECTOR | LVT_MODE_DEADLINE) } { return false; }
    // A successful MMIO/MSR instruction is not sufficient evidence that the
    // local APIC accepted the transition. Linux keeps the clockevent state
    // authoritative only after the device programming path succeeds; verify
    // the LVT before allowing the scheduler to publish its deadline.
    // SAFETY: this CPU owns the enabled LAPIC timer register transition.
    matches!(unsafe { read_register(REG_LVT_TIMER) },
        Some(v) if v & (0xff | LVT_MODE_DEADLINE) == TIMER_VECTOR | LVT_MODE_DEADLINE)
}

/// Configure the LAPIC timer in one-shot mode, masked (no IRQ
/// delivery yet -- this is purely a hardware-tick smoke). Returns
/// the current count register reading after a brief busy spin so
/// the caller can confirm the counter is decrementing.
///
/// `initial_count` is loaded into the timer's Initial Count
/// Register; with divide=0b1011 (1) the LAPIC bus clock decrements
/// the count register by one per cycle.
///
/// # SAFETY: caller asserts `enable` has run and `LAPIC_BASE_VA`
/// is non-zero. Single-CPU, IRQ-off.
/// # C: O(spin)
/// # Ctx: pre-init, single-CPU
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn timer_smoke(initial_count: u32) -> Option<(u32, u32)> {
    // SAFETY: caller owns this enabled LAPIC timer register transition.
    unsafe {
        if !write_register(REG_TIMER_DIV, 0b1011)
            || !write_register(REG_LVT_TIMER, 0x40 | (1 << 16))
            || !write_register(REG_TIMER_INIT, initial_count) { return None; }
    }
    // SAFETY: the timer current-count register is readable after programming the enabled LAPIC.
    let a = unsafe { read_register(REG_TIMER_CUR) }?;
    for _ in 0..1024 { core::hint::spin_loop(); }
    // SAFETY: same enabled-LAPIC timer-read contract as the first current-count sample.
    let b = unsafe { read_register(REG_TIMER_CUR) }?;
    // SAFETY: caller owns this enabled LAPIC timer register transition.
    let _ = unsafe { write_register(REG_TIMER_INIT, 0) };
    Some((a, b))
}
