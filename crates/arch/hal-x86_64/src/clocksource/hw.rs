// Counter reads for the registered clocksources. Kernel builds touch the
// hardware; hosted builds return values a test injects.

/// HPET main counter register offset.
pub const HPET_COUNTER: u64 = 0xf0;
/// HPET main counter tick period in femtoseconds.
pub const HPET_PERIOD: u64 = 0x04;
/// HPET general configuration; bit 0 starts the main counter, bit 1 routes
/// legacy interrupts (left clear).
pub const HPET_CFG: u64 = 0x10;
pub const HPET_CFG_ENABLE: u32 = 1 << 0;

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
mod imp {
    /// Time-stamp counter: the one `rdtsc` in the kernel. # C: O(1)
    #[inline]
    pub fn tsc() -> u64 {
        let lo: u32; let hi: u32;
        // SAFETY: `rdtsc` is unprivileged (CR4.TSD clear), reads no memory
        // and writes only EAX/EDX.
        unsafe { core::arch::asm!("rdtsc", lateout("eax") lo, lateout("edx") hi, options(nomem, nostack, preserves_flags)); }
        ((hi as u64) << 32) | (lo as u64)
    }
    /// TSC read ordered after every earlier load (`lfence; rdtsc`). # C: O(1)
    #[inline]
    pub fn tsc_ordered() -> u64 {
        // SAFETY: `lfence` is an SSE2 fence (kernel floor) with no operands.
        unsafe { core::arch::asm!("lfence", options(nostack, preserves_flags)); }
        tsc()
    }
    /// `IA32_TSC_ADJUST`; `None` when the MSR faults. # C: O(1)
    pub fn tsc_adjust() -> Option<i64> {
        // SAFETY: CPL=0; an absent MSR's #GP is recovered by the fixup.
        unsafe { crate::cpu::rdmsr_safe(crate::msr::IA32_TSC_ADJUST) }.map(|v| v as i64)
    }
    /// Write `IA32_TSC_ADJUST` on this CPU. # C: O(1)
    pub fn set_tsc_adjust(v: i64) {
        // SAFETY: CPL=0; callers write only after `tsc_adjust` read it, so the MSR exists.
        let _ = unsafe { crate::cpu::wrmsr_safe(crate::msr::IA32_TSC_ADJUST, v as u64) };
    }
    /// # C: O(1)
    pub fn mmio32(va: u64) -> u32 {
        // SAFETY: `va` is a register of the HPET block mapped Device-attr by
        // the registrant (`init_hpet` contract); a load has no side effect.
        unsafe { core::ptr::read_volatile(va as *const u32) }
    }
    /// # C: O(1)
    pub fn mmio32_write(va: u64, v: u32) {
        // SAFETY: as `mmio32`; the registrant owns the HPET configuration.
        unsafe { core::ptr::write_volatile(va as *mut u32, v) }
    }
    /// # C: O(1)
    pub fn port32(port: u16) -> u32 {
        crate::io::operation_region_access(port as u64, 32, None).unwrap_or(0) as u32
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
mod imp {
    use core::sync::atomic::{AtomicU64, Ordering};
    /// Hosted counter values, one per source, set by tests.
    pub static FAKE: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    /// # C: O(1)
    pub fn tsc() -> u64 { FAKE[0].load(Ordering::Relaxed) }
    /// # C: O(1)
    pub fn tsc_ordered() -> u64 { tsc() }
    /// # C: O(1)
    pub fn tsc_adjust() -> Option<i64> { None }
    /// # C: O(1)
    pub fn set_tsc_adjust(_: i64) {}
    /// # C: O(1)
    pub fn mmio32(_: u64) -> u32 { FAKE[1].load(Ordering::Relaxed) as u32 }
    /// # C: O(1)
    pub fn mmio32_write(_: u64, _: u32) {}
    /// # C: O(1)
    pub fn port32(_: u16) -> u32 { FAKE[2].load(Ordering::Relaxed) as u32 }
}

pub use imp::*;
