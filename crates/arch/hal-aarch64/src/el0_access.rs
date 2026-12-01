//! Boot CPUs reduce their cache descriptors before any PE enters userspace.
//! A restarted CPU must support the cache contract already visible to EL0.

use core::sync::atomic::{AtomicU64, Ordering};
use crate::cpuid::{CTR_DIC, CTR_IDC, CTR_RES1};

const SCTLR_UCI: u64 = 1 << 26;
const SCTLR_UCT: u64 = 1 << 15;
const MIDR_A53_R0: u64 = 0x410f_d030;
const MIDR_EXCEPT_REVISION: u64 = 0xffff_fff0;
const TRAP_CLEAN: u64 = 1 << 32;
const FINAL: u64 = 1 << 33;
const L1IP_SHIFT: u32 = 14;
const VIPT: u64 = 2;
const IMINLINE: u32 = 0;
const DMINLINE: u32 = 16;
const ERG: u32 = 20;
const CWG: u32 = 24;
const CTR_FIELDS: u64 = CTR_RES1 | CTR_DIC | CTR_IDC | (0xfff << DMINLINE) | (3 << L1IP_SHIFT) | 0xf;
static SYSTEM_CACHE: AtomicU64 = AtomicU64::new(0);

fn cpu_cache(midr: u64, effective_ctr: u64) -> u64 {
    let early_a53 = midr & MIDR_EXCEPT_REVISION == MIDR_A53_R0 && midr & 0xf <= 2;
    (effective_ctr & CTR_FIELDS) | if early_a53 { TRAP_CLEAN } else { 0 }
}

fn merge(system: u64, local: u64) -> u64 {
    if system == 0 { return local; }
    let mut value = ((system | local) & TRAP_CLEAN) | (system & local & (CTR_DIC | CTR_IDC | CTR_RES1));
    let policy = if (system ^ local) & (3 << L1IP_SHIFT) == 0 { (system >> L1IP_SHIFT) & 3 } else { VIPT };
    value |= policy << L1IP_SHIFT;
    for shift in [IMINLINE, DMINLINE, ERG, CWG] {
        let a = (system >> shift) & 0xf;
        let b = (local >> shift) & 0xf;
        let field = if shift == IMINLINE || shift == DMINLINE { a.min(b) }
            else if a == 0 || b == 0 { 0 } else { a.max(b) };
        value |= field << shift;
    }
    value
}

fn register(system: &AtomicU64, local: u64) -> bool {
    system.fetch_update(Ordering::AcqRel, Ordering::Acquire, |prior| {
        let merged = merge(prior, local);
        if prior & FINAL == 0 { Some(merged) }
        else if merged == prior & !FINAL { Some(prior) } else { None }
    }).is_ok()
}

fn controls(sctlr: u64, system: u64, raw_ctr: u64) -> u64 {
    let mut value = sctlr & !(SCTLR_UCI | SCTLR_UCT);
    if system & TRAP_CLEAN == 0 { value |= SCTLR_UCI; }
    if (system & CTR_FIELDS) == raw_ctr { value |= SCTLR_UCT; }
    value
}

pub(super) fn user_ctr() -> u64 { SYSTEM_CACHE.load(Ordering::Acquire) & CTR_FIELDS }

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub(super) fn apply_final_cache_controls() {
    let mut system = SYSTEM_CACHE.load(Ordering::Acquire);
    while system & FINAL == 0 {
        core::hint::spin_loop();
        system = SYSTEM_CACHE.load(Ordering::Acquire);
    }
    let raw_ctr: u64;
    // SAFETY: reads and updates this PE's system registers at bring-up before it runs EL0.
    unsafe {
        core::arch::asm!("mrs {}, ctr_el0", out(reg) raw_ctr, options(nomem, nostack, preserves_flags));
        let value = controls(crate::read_sctlr_el1(), system, raw_ctr);
        core::arch::asm!("msr sctlr_el1, {}", "isb", in(reg) value, options(nostack, preserves_flags));
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub(super) fn finish_cache_discovery() {
    SYSTEM_CACHE.fetch_or(FINAL, Ordering::AcqRel);
    apply_final_cache_controls();
}

/// Configure per-CPU EL0 instruction access before scheduling userspace.
/// # Safety
/// Called at EL1 during bring-up. Only the boot CPU initializes system POE.
/// # C: O(number of concurrently registering PEs)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub unsafe fn init_el0_access(boot_cpu: bool) {
    crate::fpu_enable();
    // SAFETY: boot path owns CPACR_EL1 and CNTKCTL_EL1 on this PE.
    unsafe {
        crate::setup_poe(boot_cpu);
        crate::timer::enable_el0_counter_access();
    }
    if !register(&SYSTEM_CACHE, cpu_cache(crate::cpuid::midr_el1(), crate::cpuid::ctr_el0())) {
        klog::write_raw(b"[cpu] incompatible EL0 cache properties on late CPU\n");
        // SAFETY: this late secondary has not published itself online or accepted work.
        unsafe { crate::psci::cpu_off(); }
        loop { crate::halt(); }
    }
}

#[cfg(test)]
#[path = "el0_access/tests.rs"]
mod tests;
