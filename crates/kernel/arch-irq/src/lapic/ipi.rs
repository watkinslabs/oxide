// Interrupt-command register transport: the hardware half of `icr_send`.
// Every ICR write in the kernel goes through `write_icr` (raw command,
// INIT/SIPI) or `send_ipi_phys` (fixed/NMI IPI).

use core::sync::atomic::Ordering;
use sync::IrqGate;

use super::regs::{apic_id_valid, busy_wait_us, read_icr_register, wrmsr, x2apic_active, LAPIC_BASE_VA,
    MSR_X2APIC_ICR, REG_ICR_HI, REG_ICR_LO};
use crate::icr_send::{self, IcrPort};

/// ICR delivery-status (send pending) bit.
const ICR_BUSY: u64 = 1 << 12;
/// Linux `safe_apic_wait_icr_idle` bound: 1000 polls 100 µs apart.
const ICR_IDLE_POLLS: u32 = 1_000;
const ICR_IDLE_POLL_US: u64 = 100;

/// Live local-APIC ICR. Constructed only after `enable` mapped the xAPIC
/// window or selected x2APIC on this CPU.
struct Hw { x2: bool, va: u64 }

impl IcrPort for Hw {
    fn x2apic(&self) -> bool { self.x2 }
    fn irq_save(&mut self) -> u64 {
        // SAFETY: paired with `irq_restore` by every `icr_send` sequence.
        unsafe { hal_x86_64::X86IrqGate::save_disable() }
    }
    fn irq_restore(&mut self, flags: u64) {
        // SAFETY: `flags` came from the matching `irq_save`.
        unsafe { hal_x86_64::X86IrqGate::restore(flags) }
    }
    fn wait_idle(&mut self, bounded: bool) {
        // SAFETY: the LAPIC is enabled on this CPU (constructor contract).
        unsafe { if bounded { let _ = wait_icr_idle_timeout(); } else { wait_icr_idle(); } }
    }
    fn write_icr2(&mut self, value: u32) {
        // SAFETY: the mapped xAPIC page covers ICR2; the caller disabled interrupts.
        unsafe { core::ptr::write_volatile((self.va + REG_ICR_HI as u64) as *mut u32, value) }
    }
    fn write_icr(&mut self, value: u32) {
        // SAFETY: the mapped xAPIC page covers ICR; this write sends the command.
        unsafe { core::ptr::write_volatile((self.va + REG_ICR_LO as u64) as *mut u32, value) }
    }
    fn msr_fence(&mut self) { hal_x86_64::weak_wrmsr_fence(); }
    fn write_x2apic_icr(&mut self, value: u64) {
        // SAFETY: x2APIC mode is active, so MSR 0x830 is the 64-bit ICR.
        unsafe { wrmsr(MSR_X2APIC_ICR, value) }
    }
}

/// The ICR port for `dest`, or `None` when the LAPIC is not reachable or
/// the destination is not addressable in the selected mode. # C: O(1)
fn port_for(dest: u32) -> Option<Hw> {
    if !apic_id_valid(dest) { return None; }
    if x2apic_active() { return Some(Hw { x2: true, va: 0 }); }
    let va = LAPIC_BASE_VA.load(Ordering::Acquire);
    (va != 0).then_some(Hw { x2: false, va })
}

/// Raw ICR command to `target_apic_id` (INIT/SIPI bring-up). Interrupt-atomic;
/// caller owns idle waits. Returns false when nothing was written.
/// # SAFETY: LAPIC enabled; the command suits the target's state.
/// # C: O(1)
pub unsafe fn write_icr(target_apic_id: u32, lo: u32) -> bool {
    let Some(mut hw) = port_for(target_apic_id) else { return false; };
    icr_send::icr_write(&mut hw, target_apic_id, lo);
    true
}

/// Send one physical-destination IPI (`lo` = vector | delivery mode). Linux
/// `default_send_IPI_single_phys` / `x2apic_send_IPI`. Returns false when
/// nothing was sent.
/// # SAFETY: LAPIC enabled on this CPU. Callable with IRQs on or off.
/// # C: O(1) + hardware idle wait
pub unsafe fn send_ipi_phys(target_apic_id: u32, lo: u32) -> bool {
    let Some(mut hw) = port_for(target_apic_id) else { return false; };
    icr_send::send_phys(&mut hw, target_apic_id, lo);
    true
}

/// Spin until the ICR delivery-status bit clears.
/// # SAFETY: LAPIC enabled on this CPU.
/// # C: O(spin) -- bounded by hardware delivery latency
unsafe fn wait_icr_idle() {
    loop {
        // SAFETY: this forwards the caller's enabled-LAPIC contract to the register backend.
        let Some(icr) = (unsafe { read_icr_register() }) else { return; };
        if icr & ICR_BUSY == 0 { break; }
        // SAFETY: spin loop hint; pause has no side effect outside microarch hinting.
        unsafe { core::arch::asm!("pause", options(nomem, nostack, preserves_flags)); }
    }
}

/// Linux `safe_apic_wait_icr_idle()`: wait at most 100 ms for the previous
/// ICR delivery to complete. CPU startup/hotplug must fail and unwind instead
/// of hanging the surviving CPU forever on a broken or absent destination.
/// # SAFETY: caller owns the enabled LAPIC ICR transport.
/// # C: O(1000 hardware polls), bounded to 100 ms
pub unsafe fn wait_icr_idle_timeout() -> bool {
    // x2APIC has no delivery-status bit to wait on.
    if x2apic_active() { return true; }
    let mut tries = 0;
    while tries < ICR_IDLE_POLLS {
        // SAFETY: forwarded enabled-LAPIC contract.
        let Some(icr) = (unsafe { read_icr_register() }) else { return false; };
        if icr & ICR_BUSY == 0 { return true; }
        busy_wait_us(ICR_IDLE_POLL_US);
        tries += 1;
    }
    false
}
