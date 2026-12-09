// Local APIC bring-up per `22§6` (x86_64 only).
//
// Maps LAPIC's MMIO page (phys typically 0xFEE00000 from MADT) into
// kernel space via the device mapper, asserts IA32_APIC_BASE.E, and
// programs the Spurious Interrupt Vector Register's software-enable
// bit. Reads back the APIC ID + version as a sanity check.
//
// Timer LVT + IRQ wiring rides alongside the IDT vector binding +
// EOI helper that follow this PR.

#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// Architectural offsets and field encodings live in `crate::apicdef`, ungated
// so the suspend/resume state machine can be tested on the host. Re-exported
// here under the names this module's callers already use.
#[cfg(target_arch = "x86_64")]
pub(super) use crate::apicdef::{
    REG_ID, REG_VERSION, REG_SVR, REG_LVT_TIMER, REG_TIMER_INIT, REG_TIMER_CUR,
    REG_TIMER_DIV, SVR_ENABLE,
};
#[cfg(target_arch = "x86_64")]
use crate::apicdef::REG_EOI;
#[cfg(target_arch = "x86_64")]
pub(super) use crate::apicdef::{REG_ICR_HI, REG_ICR_LO};
/// Highest APIC ID this mode can address; CPUs above it are not brought up.
#[cfg(target_arch = "x86_64")]
static MAX_APIC_ID: AtomicU32 = AtomicU32::new(XAPIC_MAX_APIC_ID);

/// Default spurious-interrupt vector. Lowest 4 bits must be 1 on
/// pre-Pentium-4 hardware; we set 0xFF for compatibility.
#[cfg(target_arch = "x86_64")]
pub(super) const SPURIOUS_VECTOR: u32 = 0xFF;

/// IA32_APIC_BASE MSR (0x1B). Bit 11 = global enable.
#[cfg(target_arch = "x86_64")]
pub(super) const MSR_IA32_APIC_BASE: u32 = 0x1B;
#[cfg(target_arch = "x86_64")]
pub(super) const APIC_GLOBAL_ENABLE: u64 = 1 << 11;
/// IA32_APIC_BASE bit 10 = x2APIC mode (EXTD). When set, the LAPIC is driven
/// entirely through MSRs and the xAPIC MMIO window is DISABLED.
#[cfg(target_arch = "x86_64")]
const APIC_X2_ENABLE: u64 = 1 << 10;
/// x2APIC EOI register MSR (Intel SDM Vol 3 Table 10-6): write 0 to signal EOI.
#[cfg(target_arch = "x86_64")]
const MSR_X2APIC_EOI: u32 = 0x80B;
/// First x2APIC register MSR. Each 16-byte LAPIC register slot has one MSR.
#[cfg(target_arch = "x86_64")]
pub(super) const MSR_X2APIC_ICR: u32 = 0x830;
use crate::lapic_encoding::{icr_destination_fits, x2apic_mode, X2apicInputs, X2apicMode, XAPIC_MAX_APIC_ID};


/// True iff EOI must go through the x2APIC EOI MSR (0x80B) instead of the xAPIC
/// MMIO register at `LAPIC_VA+0xB0`. GAP-2 hardening: an MSR EOI never
/// page-walks the active root, so a stale/clobbered user-root PML4 can't fault
/// the EOI. Set by `enable`/`enable_for_ap` ONLY when firmware already put the
/// CPU in x2APIC mode (see those fns for why we don't flip the mode ourselves).
#[cfg(target_arch = "x86_64")]
static X2APIC_EOI: AtomicBool = AtomicBool::new(false);
/// BSP-selected x2APIC mode, consumed by every AP before it programs LAPIC state.
#[cfg(target_arch = "x86_64")]
static X2APIC_REQUESTED: AtomicBool = AtomicBool::new(false);

/// x2APIC supported by every CPU up so far (capability record, `20§2.2`).
/// Detection only; does not imply x2APIC mode is enabled. # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
fn x2apic_supported() -> bool { hal_x86_64::cpucaps::has(hal_x86_64::cpucaps::feature::X2APIC) }

/// Select the full local-APIC register interface for this CPU. Firmware that
/// entered x2APIC mode disables the MMIO aperture, so every register access
/// must use the paired x2APIC MSR instead. This kernel consumes that firmware
/// mode but does not select it itself.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(super) fn select_eoi_path() {
    // SAFETY: rdmsr on IA32_APIC_BASE is privileged but legal at CPL=0; pure read.
    let base = unsafe { rdmsr(MSR_IA32_APIC_BASE) };
    if x2apic_supported() && (base & APIC_X2_ENABLE) != 0 {
        X2APIC_EOI.store(true, Ordering::Release);
    }
}

/// True when this CPU's local APIC is addressed through MSRs rather than the
/// memory-mapped window. Firmware may leave a CPU in that mode; this kernel
/// never selects it. Every path that touches a local-APIC register has to ask,
/// because the memory-mapped window is DISABLED in that mode and a write
/// through it is silently lost.
/// # C: O(1)
#[cfg(target_arch = "x86_64")]
pub(crate) fn x2apic_active() -> bool { X2APIC_EOI.load(Ordering::Acquire) }

/// Boot x2APIC selection (`x2apic_mode`) applied on the BSP before AP
/// startup. Returns true when x2APIC transport is active afterwards.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) fn enable_x2apic_transport(remap_x2apic: bool) -> bool {
    // SAFETY: rdmsr on IA32_APIC_BASE is privileged but legal at CPL=0; pure read.
    let base = unsafe { rdmsr(MSR_IA32_APIC_BASE) };
    let hyp = hal_x86_64::cpucaps::hypervisor::platform();
    let mode = x2apic_mode(X2apicInputs {
        cpu_supports: x2apic_supported(), firmware_x2apic: base & APIC_X2_ENABLE != 0, remap_x2apic,
        hyp_x2apic_available: hyp.x2apic_available, hyp_msi_ext_dest_id: hyp.msi_ext_dest_id,
    });
    match mode {
        X2apicMode::Xapic => {
            if x2apic_supported() { klog::write_raw(b"[APIC] xAPIC mode: x2APIC needs interrupt remapping or a hypervisor guarantee\n"); }
            MAX_APIC_ID.store(XAPIC_MAX_APIC_ID, Ordering::Release); false
        }
        // Leaving firmware x2APIC is not implemented (the selection runs after
        // local-APIC programming); the firmware mode stays in use.
        X2apicMode::Disable => { MAX_APIC_ID.store(u32::MAX, Ordering::Release); true }
        X2apicMode::X2apic { max_apic_id } => {
            // SAFETY: BSP runs this before AP startup; IA32_APIC_BASE permits the architected x2APIC mode transition.
            unsafe { wrmsr(MSR_IA32_APIC_BASE, base | APIC_GLOBAL_ENABLE | APIC_X2_ENABLE); }
            MAX_APIC_ID.store(max_apic_id, Ordering::Release);
            klog::write_raw(b"[APIC] x2APIC mode, max APIC ID ");
            klog::write_dec_u64(max_apic_id as u64);
            klog::write_raw(b"\n");
            X2APIC_REQUESTED.store(true, Ordering::Release); select_eoi_path(); true
        }
    }
}

/// Whether `apic_id` is addressable in the selected APIC mode. # C: O(1)
#[cfg(target_arch = "x86_64")]
pub fn apic_id_valid(apic_id: u32) -> bool {
    icr_destination_fits(MAX_APIC_ID.load(Ordering::Acquire), apic_id)
}

/// Enters the BSP-selected x2APIC mode on an AP before local register access.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) fn enable_x2apic_for_ap() -> bool {
    if !X2APIC_REQUESTED.load(Ordering::Acquire) { return false; }
    if !x2apic_supported() { return false; }
    // SAFETY: this AP is the sole writer of its IA32_APIC_BASE before LAPIC initialization.
    unsafe { let base = rdmsr(MSR_IA32_APIC_BASE); wrmsr(MSR_IA32_APIC_BASE, base | APIC_GLOBAL_ENABLE | APIC_X2_ENABLE); }
    select_eoi_path(); true
}

/// Mapped kernel VA after `enable` runs. `0` until then.
#[cfg(target_arch = "x86_64")]
pub static LAPIC_BASE_VA: AtomicU64 = AtomicU64::new(0);

/// Read one local-APIC register through the active architectural interface.
/// # SAFETY: caller runs at CPL 0 after LAPIC access was established; `offset`
/// is a valid 16-byte-aligned local-APIC register offset.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) unsafe fn read_register(offset: usize) -> Option<u32> {
    if offset & 0xf != 0 || offset >= 4096 { return None; }
    if x2apic_active() {
        // SAFETY: x2APIC mode is active, so this offset has the architected MSR address.
        return Some(unsafe { rdmsr(crate::lapic_shutdown::x2apic_msr_for_offset(offset)?) } as u32);
    }
    let va = LAPIC_BASE_VA.load(Ordering::Acquire);
    if va == 0 { return None; }
    // SAFETY: the enabled xAPIC page covers the checked local-APIC register offset.
    Some(unsafe { core::ptr::read_volatile((va + offset as u64) as *const u32) })
}

/// Write one local-APIC register through the active architectural interface.
/// # SAFETY: caller runs at CPL 0 after LAPIC access was established, owns the
/// target register transition, and supplies a valid 16-byte-aligned offset.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) unsafe fn write_register(offset: usize, value: u32) -> bool {
    if offset & 0xf != 0 || offset >= 4096 { return false; }
    if x2apic_active() {
        let Some(msr) = crate::lapic_shutdown::x2apic_msr_for_offset(offset) else { return false; };
        // SAFETY: x2APIC mode is active, so this offset has the architected MSR address.
        unsafe { wrmsr(msr, value as u64); }
        return true;
    }
    let va = LAPIC_BASE_VA.load(Ordering::Acquire);
    if va == 0 { return false; }
    // SAFETY: the enabled xAPIC page covers the checked local-APIC register offset.
    unsafe { core::ptr::write_volatile((va + offset as u64) as *mut u32, value); }
    true
}

/// Read the interrupt-command register, including x2APIC's destination word.
/// # SAFETY: caller runs at CPL 0 after LAPIC access was established.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) unsafe fn read_icr_register() -> Option<u64> {
    if x2apic_active() {
        // SAFETY: x2APIC ICR is readable through MSR 0x830 while the mode is active.
        return Some(unsafe { rdmsr(MSR_X2APIC_ICR) });
    }
    let va = LAPIC_BASE_VA.load(Ordering::Acquire);
    if va == 0 { return None; }
    // SAFETY: the enabled xAPIC page covers the ICR low register word.
    Some(unsafe { core::ptr::read_volatile((va + REG_ICR_LO as u64) as *const u32) } as u64)
}

/// Send EOI to the LAPIC. No-op if `enable` hasn't run.
/// # SAFETY: pair with an in-progress IRQ; writes EOI at offset 0xB0.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn eoi() {
    // x2APIC mode (GAP-2 hardening): EOI via MSR 0x80B never page-walks the
    // active root, so a stale/clobbered user-root PML4 can't fault it. Only
    // taken when the CPU is actually in x2APIC mode (see `select_eoi_path`).
    if X2APIC_EOI.load(Ordering::Acquire) {
        // SAFETY: wrmsr on the x2APIC EOI MSR is legal at CPL=0 in x2APIC mode; writing 0 signals EOI per Intel SDM Vol 3.
        unsafe { wrmsr(MSR_X2APIC_EOI, 0); }
        return;
    }
    // SAFETY: IRQ dispatch owns the EOI transition after this LAPIC was enabled.
    let _ = unsafe { write_register(REG_EOI, 0) };
}

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) use hal_x86_64::{rdmsr, wrmsr};

/// This CPU's local APIC ID — LAPIC reg 0x20, bits 24-31 (xAPIC).
/// Used by AP bring-up to identify the BSP (skip self) off the MADT.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub fn local_apic_id() -> u32 {
    // SAFETY: callers only ask after the local APIC was enabled during boot.
    let v = unsafe { read_register(REG_ID) }.unwrap_or(0);
    if x2apic_active() { v } else { v >> 24 }
}

/// Rough busy-wait (~`us` µs) for the INIT→SIPI→SIPI hand-off delays
/// (Intel SDM Vol 3 §8.4.4.1). Uncalibrated `pause` spin — QEMU is
/// lenient on AP-startup timing and this only runs during bring-up;
/// avoids depending on a running/calibrated timer (which could hang).
/// # C: O(us)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub fn busy_wait_us(us: u64) {
    let iters = us.saturating_mul(100);
    for _ in 0..iters {
        // SAFETY: `pause` is a microarchitectural hint, no side effects.
        unsafe { core::arch::asm!("pause", options(nomem, nostack, preserves_flags)); }
    }
}
