// GICv2 programming model: distributor plus a memory-mapped, per-CPU banked
// CPU interface (`22§5`). SGI/PPI state is banked in the distributor's first
// words, SPIs route by an eight-bit CPU-interface target mask, SGIs are raised
// through `GICD_SGIR`, and an interrupt is acknowledged and completed through
// `GICC_IAR`/`GICC_EOIR` in EOI mode 0 (one write drops priority and
// deactivates). Interrupt groups are left at their reset state: on a CPU
// interface without security extensions every interrupt is Group 0, signalled
// as IRQ while FIQ bypass stays disabled.

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::gic_platform::{sgir, v2_cpu_mask};
use crate::gic_trigger::icfgr_with_trigger;
use crate::gicdef::{
    ALL_BITS, GICC_APR0, GICC_APR_WORDS, GICC_CTLR, GICC_DIS_BYPASS_MASK, GICC_ENABLE, GICC_EOIR, GICC_IAR,
    GICC_IIDR, GICC_IIDR_V2, GICC_IIDR_V2_MASK, GICC_INT_PRI_THRESHOLD, GICC_PMR, GICD_CTLR, GICD_ENABLE,
    GICD_ICACTIVER, GICD_ICENABLER, GICD_ICFGR, GICD_IIDR, GICD_INT_DEF_PRI, GICD_IPRIORITYR,
    GICD_ISENABLER, GICD_ITARGETSR, GICD_SGIR, GICD_TYPER, gic_irqs,
};

use super::ids::SPI_BASE;
use super::regs::GICD_VA;

/// Banked CPU-interface VA (same address on every CPU).
pub(super) static GICC_VA: AtomicU64 = AtomicU64::new(0);
/// CPU-interface target bit per logical CPU, recorded by that CPU's own
/// bring-up from the banked target registers.
static CPU_MAP: [AtomicU8; cpu::MAX_CPUS] = [const { AtomicU8::new(0) }; cpu::MAX_CPUS];
/// Banked `GICD_ITARGETSR0..7` words the reading CPU's own bit is found in.
const BANKED_TARGET_WORDS: u64 = 8;
/// Bytes covered by one word of a one-byte-per-INTID register.
const BYTES_PER_WORD: u32 = 4;

#[inline(always)]
unsafe fn rd(base: u64, off: usize) -> u32 {
    // SAFETY: caller passes a Device-mapped GIC window and an in-window offset.
    unsafe { ((base + off as u64) as *const u32).read_volatile() }
}
#[inline(always)]
unsafe fn wr(base: u64, off: usize, v: u32) {
    // SAFETY: as `rd`.
    unsafe { ((base + off as u64) as *mut u32).write_volatile(v) }
}
#[inline(always)]
unsafe fn wr8(base: u64, off: u64, v: u8) {
    // SAFETY: as `rd`; byte-accessible distributor priority/target registers.
    unsafe { ((base + off) as *mut u8).write_volatile(v) }
}

fn repeat(b: u8) -> u32 { u32::from_ne_bytes([b; 4]) }

/// This CPU's interface bit from the banked target registers. # C: O(8)
/// # SAFETY: `gicd` is the mapped distributor.
unsafe fn this_cpu_mask(gicd: u64) -> u8 {
    // SAFETY: the eight banked target words lie inside the distributor window.
    v2_cpu_mask((0..BANKED_TARGET_WORDS).map(|i| unsafe { rd(gicd, GICD_ITARGETSR + i as usize * 4) }))
}

fn this_logical_cpu() -> usize {
    cpu::logical_id_for_hardware(hal_aarch64::mpidr_affinity()).unwrap_or(0) as usize
}

/// Distributor bring-up: disable, route every SPI to this CPU, default SPI
/// configuration (level, default priority, inactive, disabled), re-enable.
/// Returns `(GICD_TYPER, GICD_IIDR, GICC_IIDR)`.
/// # SAFETY: `gicd`/`gicc` are freshly Device-mapped; boot CPU, IRQs masked.
/// # C: O(implemented INTIDs)
pub(super) unsafe fn init(gicd: u64, gicc: u64) -> (u32, u32, u32) {
    // SAFETY: per fn contract; every offset below is inside the distributor.
    unsafe {
        wr(gicd, GICD_CTLR, 0);
        let typer = rd(gicd, GICD_TYPER);
        let irqs = gic_irqs(typer);
        let mask = repeat(this_cpu_mask(gicd));
        for i in (SPI_BASE..irqs).step_by(BYTES_PER_WORD as usize) { wr(gicd, GICD_ITARGETSR + i as usize, mask); }
        for i in (SPI_BASE..irqs).step_by(16) { wr(gicd, GICD_ICFGR + (i / 4) as usize, 0); }
        for i in (SPI_BASE..irqs).step_by(BYTES_PER_WORD as usize) {
            wr(gicd, GICD_IPRIORITYR + i as usize, repeat(GICD_INT_DEF_PRI));
        }
        for i in (SPI_BASE..irqs).step_by(32) {
            wr(gicd, GICD_ICACTIVER + (i / 8) as usize, ALL_BITS);
            wr(gicd, GICD_ICENABLER + (i / 8) as usize, ALL_BITS);
        }
        wr(gicd, GICD_CTLR, GICD_ENABLE);
        GICC_VA.store(gicc, Ordering::Release);
        hal_aarch64::gic_park::set_mmio_cpu_interface(gicc + GICC_CTLR as u64);
        (typer, rd(gicd, GICD_IIDR), rd(gicc, GICC_IIDR))
    }
}

/// Per-CPU bring-up, every CPU including the boot one: record this CPU's
/// target bit, reset its banked SGI/PPI state, open the priority mask and
/// enable the CPU interface (preserving the bypass-disable bits).
/// # SAFETY: `init` ran; caller is the CPU being brought up, IRQs masked.
/// # C: O(32)
pub(super) unsafe fn cpu_init() {
    let gicd = GICD_VA.load(Ordering::Acquire);
    let gicc = GICC_VA.load(Ordering::Acquire);
    // SAFETY: both windows are mapped by `init`; banked registers are this CPU's.
    unsafe {
        let mask = this_cpu_mask(gicd);
        let me = this_logical_cpu();
        if let Some(slot) = CPU_MAP.get(me) { slot.store(mask, Ordering::Release); }
        for (i, slot) in CPU_MAP.iter().enumerate() {
            if i != me { slot.fetch_and(!mask, Ordering::AcqRel); }
        }
        wr(gicd, GICD_ICACTIVER, ALL_BITS);
        wr(gicd, GICD_ICENABLER, ALL_BITS);
        for i in (0..SPI_BASE).step_by(BYTES_PER_WORD as usize) {
            wr(gicd, GICD_IPRIORITYR + i as usize, repeat(GICD_INT_DEF_PRI));
        }
        wr(gicc, GICC_PMR, GICC_INT_PRI_THRESHOLD);
        if rd(gicc, GICC_IIDR) & GICC_IIDR_V2_MASK == GICC_IIDR_V2 {
            for i in 0..GICC_APR_WORDS { wr(gicc, GICC_APR0 + i * 4, 0); }
        }
        let bypass = rd(gicc, GICC_CTLR) & GICC_DIS_BYPASS_MASK;
        wr(gicc, GICC_CTLR, bypass | GICC_ENABLE);
        core::arch::asm!("dsb sy", "isb", options(nostack, preserves_flags));
    }
}

/// Enable `intid` at `prio`; `level` selects the trigger for PPIs/SPIs.
/// SGI/PPI state is this CPU's banked copy; SPIs also target the boot CPU.
/// # SAFETY: `init` ran; caller owns `intid`.
/// # C: O(1)
pub(super) unsafe fn enable_line(intid: u32, prio: u8, level: Option<bool>) {
    let gicd = GICD_VA.load(Ordering::Acquire);
    if gicd == 0 { return; }
    // SAFETY: every offset is inside the mapped distributor.
    unsafe {
        if let Some(level) = level {
            let off = GICD_ICFGR + (intid / 16) as usize * 4;
            wr(gicd, off, icfgr_with_trigger(rd(gicd, off), intid, level));
        }
        wr8(gicd, GICD_IPRIORITYR as u64 + intid as u64, prio);
        if intid >= SPI_BASE {
            let boot = CPU_MAP[cpu::logical_id_for_hardware(cpu::smp::boot_cpu_id()).unwrap_or(0) as usize]
                .load(Ordering::Acquire);
            wr8(gicd, GICD_ITARGETSR as u64 + intid as u64, boot);
        }
        wr(gicd, GICD_ISENABLER + (intid / 32) as usize * 4, 1 << (intid % 32));
        core::arch::asm!("dsb sy", "isb", options(nostack, preserves_flags));
    }
}

/// Disable `intid` (banked for SGIs/PPIs). # C: O(1)
/// # SAFETY: `init` ran; caller owns `intid`.
pub(super) unsafe fn disable_line(intid: u32) {
    let gicd = GICD_VA.load(Ordering::Acquire);
    if gicd == 0 { return; }
    // SAFETY: ICENABLER word for `intid` is inside the mapped distributor.
    unsafe { wr(gicd, GICD_ICENABLER + (intid / 32) as usize * 4, 1 << (intid % 32)); }
}

/// This CPU's banked SGI/PPI enable word. # C: O(1)
/// # SAFETY: `init` ran.
pub(super) unsafe fn private_enables() -> u32 {
    // SAFETY: GICD_ISENABLER0 is banked per CPU inside the mapped distributor.
    unsafe { rd(GICD_VA.load(Ordering::Acquire), GICD_ISENABLER) }
}

/// Raise SGI `intid` on logical CPU `cpu`; no-op until that CPU recorded its
/// interface bit. # C: O(1)
/// # SAFETY: `init` ran.
pub(super) unsafe fn send_sgi(cpu: u32, intid: u32) {
    let Some(mask) = CPU_MAP.get(cpu as usize).map(|m| m.load(Ordering::Acquire)) else { return };
    if mask == 0 { return; }
    // SAFETY: stores to Normal memory are visible before the target observes
    // the SGI; GICD_SGIR is inside the mapped distributor.
    unsafe {
        core::arch::asm!("dmb ishst", options(nostack, preserves_flags));
        wr(GICD_VA.load(Ordering::Acquire), GICD_SGIR, sgir(mask, intid));
    }
}

/// Acknowledge: the raw `GICC_IAR` value (SGI source CPU included). # C: O(1)
/// # SAFETY: in-progress IRQ on this CPU; `init` ran.
pub(super) unsafe fn ack() -> u32 {
    // SAFETY: banked GICC_IAR of this CPU's mapped interface.
    unsafe { rd(GICC_VA.load(Ordering::Acquire), GICC_IAR) }
}

/// Complete: write the acknowledged value back unchanged so an SGI's source
/// CPU matches. # C: O(1)
/// # SAFETY: mirrors a prior `ack` on this CPU.
pub(super) unsafe fn eoi(raw: u32) {
    // SAFETY: banked GICC_EOIR of this CPU's mapped interface.
    unsafe { wr(GICC_VA.load(Ordering::Acquire), GICC_EOIR, raw) }
}

/// Enable or disable this CPU interface's signalling. # C: O(1)
/// # SAFETY: caller runs on the target CPU with IRQs masked.
pub(super) unsafe fn set_cpu_enabled(enabled: bool) {
    let gicc = GICC_VA.load(Ordering::Acquire);
    if gicc == 0 { return; }
    // SAFETY: banked GICC_CTLR of this CPU's mapped interface.
    unsafe {
        let v = rd(gicc, GICC_CTLR);
        wr(gicc, GICC_CTLR, if enabled { v | GICC_ENABLE } else { v & !GICC_ENABLE });
        core::arch::asm!("dsb sy", "isb", options(nostack, preserves_flags));
    }
}
