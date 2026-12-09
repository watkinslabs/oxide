use super::regs::{GICR_IGROUPR0, GICR_IPRIORITYR, GICR_ISENABLER0, GICR_SGI_OFFSET};

/// Enable SGI/PPI `intid` (< 32) in a specific redistributor's SGI frame
/// (`ap_gicr_va + 0x10000`) at default priority. Per-PE, so APs call this
/// on their own frame (the BSP's `enable_intid` only touches CPU0's).
/// # SAFETY: caller asserts `ap_gicr_va` is a mapped redistributor; intid < 32.
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub unsafe fn enable_sgi_on(ap_gicr_va: u64, intid: u32) {
    let sgi = ap_gicr_va + GICR_SGI_OFFSET;
    // SAFETY: per fn contract; IGROUPR0, ISENABLER0, and IPRIORITYR live in the SGI frame.
    unsafe {
        let bit = 1u32 << (intid & 31);
        let group = (sgi + GICR_IGROUPR0 as u64) as *mut u32;
        core::ptr::write_volatile(group, core::ptr::read_volatile(group) | bit);
        let prio = (sgi + GICR_IPRIORITYR as u64 + intid as u64) as *mut u8;
        core::ptr::write_volatile(prio, 0xa0);
        let isenabler = (sgi + GICR_ISENABLER0 as u64) as *mut u32;
        core::ptr::write_volatile(isenabler, bit);
        core::arch::asm!("dsb sy", "isb", options(nostack, preserves_flags));
    }
}

/// Raise SGI `intid` (0..15) on logical CPU `cpu`: `ICC_SGI1R_EL1` routed by
/// the CPU's MPIDR on the redistributor model, `GICD_SGIR` by its interface
/// bit on the memory-mapped model. Used as the cross-CPU resched IPI
/// (`13§9`/§11).
/// # SAFETY: caller asserts the CPU interface is enabled; intid < 16.
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub unsafe fn send_sgi(cpu: u32, intid: u32) {
    // SAFETY: per fn contract.
    if super::chip::is_v2() { return unsafe { super::v2::send_sgi(cpu, intid) }; }
    let Some(mpidr) = cpu::hardware_id_for_logical(cpu) else { return };
    let val = crate::gic_platform::sgi1r(mpidr, intid);
    // SAFETY: ICC_SGI1R_EL1 (s3_0_c12_c11_5) is writable at EL1; the barrier
    // publishes prior Normal-memory stores before the target observes the SGI.
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "msr s3_0_c12_c11_5, {v:x}",
            "isb",
            v = in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

/// Enable the IPI SGIs in this CPU's banked distributor state (memory-mapped
/// model; the redistributor model enables them per frame via `enable_sgi_on`).
/// # SAFETY: the memory-mapped model is up; caller is the CPU being set up.
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub(super) unsafe fn enable_ipis_this_cpu() {
    const SGI_PRIORITY: u8 = 0xa0;
    // SAFETY: per fn contract.
    unsafe {
        super::v2::enable_line(RESCHED_SGI, SGI_PRIORITY, None);
        super::v2::enable_line(CALL_FUNCTION_SGI, SGI_PRIORITY, None);
    }
}

/// SGI INTID used as the cross-CPU resched IPI (`13§9`/§11).
#[cfg(target_arch = "aarch64")]
pub const RESCHED_SGI: u32 = 0;
/// SGI INTID carrying generic cross-CPU function calls.
#[cfg(target_arch = "aarch64")]
pub const CALL_FUNCTION_SGI: u32 = 1;

/// arm resched-IPI: send the resched SGI to logical CPU `cpu`. Matches the `SendReschedIpiFn` ABI so it can be
/// installed via `sched::live::set_send_resched_ipi_hook`. Always
/// "succeeds" (SGI generation is fire-and-forget).
/// # SAFETY: caller asserts the GIC CPU interface is enabled on the sender.
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub unsafe fn send_resched_ipi(cpu: u32) -> bool {
    // SAFETY: per fn contract.
    unsafe { send_sgi(cpu, RESCHED_SGI); }
    true
}

/// Send the generic call-function SGI to `cpu`.
/// # SAFETY: caller asserts the GIC CPU interface is enabled on the sender.
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub unsafe fn send_call_function_ipi(cpu: u32) {
    // SAFETY: this SGI is enabled per CPU before the call transport installs.
    unsafe { send_sgi(cpu, CALL_FUNCTION_SGI); }
}

/// Install arm diag hooks. The cross-CPU heartbeat detector
/// (`sched::diag::percpu`) already names a frozen CPU + its last
/// task/syscall from another CPU — that is the primary arm visibility
/// and needs no hook. The FIQ-SGI register-dump *poke* (Group-0
/// pseudo-NMI to make the wedged CPU print its own regs) is NOT yet
/// wired: it needs the FIQ vector entries (vbar 0x300/0x500, today
/// halting) routed to a print+eret handler plus Group-0 SGI config, and
/// can't be SMP-verified in the current harness. Left uninstalled so the
/// sysrq backtrace honestly reports "no FIQ sender" rather than lying.
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub fn install_diag_hooks() {
    // intentionally no set_poke_hook — see doc comment.
}
