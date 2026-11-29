//! EL0 cache-maintenance operations and faultable execution on a stable TTBR0 mapping.

/// Architected CRm values of EL0 cache operations. Clean-only requests are
/// promoted to clean-and-invalidate on systems affected by the A53 errata.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UserCacheOp { InvalidateInstruction = 5, CleanInvalidate = 14, CleanPersist = 12, CleanDeepPersist = 13 }

/// Result of checking the EL0 translation and operating on a stable leaf.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CacheAccess { Done, NeedsPage, Fault, Unsupported }

impl UserCacheOp {
    pub(crate) fn decode(crm: u64) -> Option<Self> {
        match crm {
            5 => Some(Self::InvalidateInstruction),
            10 | 11 | 14 => Some(Self::CleanInvalidate),
            12 => Some(Self::CleanPersist),
            13 => Some(Self::CleanDeepPersist),
            _ => None,
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
    pub(crate) fn supported(self) -> bool {
        match self {
            Self::CleanPersist | Self::CleanDeepPersist => {
                let dpb = crate::cpuid::id_aa64isar1_el1() & 0xf;
                dpb >= if self == Self::CleanDeepPersist { 2 } else { 1 }
            }
            _ => true,
        }
    }

    /// Execute using the EL0 VA and the mapping's current permissions.
    /// # Safety
    /// The caller holds the active mm's mmap and PTE guards.
    /// # C: O(1)
    #[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
    pub unsafe fn on_present(self, va: hal::UserVirtAddr) -> CacheAccess {
        if !self.supported() { return CacheAccess::Unsupported; } // CPU may change while taking mmap_lock.
        let par: u64;
        // SAFETY: EL0 translation neither reads device memory nor grants access to an EL1-only leaf.
        unsafe { core::arch::asm!("mrs {irq}, daif", "msr daifset, #2", "at s1e0r, {v}",
            "isb", "mrs {p}, par_el1", "msr daif, {irq}", v = in(reg) va.as_u64(),
            p = out(reg) par, irq = out(reg) _, options(nostack, preserves_flags)); }
        if par & 1 != 0 {
            let fsc = (par >> 1) & 0x3f;
            return if matches!(fsc, 0x04..=0x0b) { CacheAccess::NeedsPage } else { CacheAccess::Fault };
        }
        macro_rules! maintain {
            ($insn:literal) => {{
                let failed: u64;
                // SAFETY: the live EL0 translation is stable under the caller's guards. A synchronous
                // abort at the cache instruction goes directly to its exception-table fixup.
                unsafe { core::arch::asm!(
                    concat!("2: ", $insn, ", {va}"), "mov {failed}, #0", "b 4f",
                    "3: mov {failed}, #1", "4:",
                    ".pushsection __ex_table,\"a\"", ".balign 8", ".long 2b - .", ".long 3b - .", ".popsection",
                    va = in(reg) va.as_u64(), failed = lateout(reg) failed, options(nostack, preserves_flags)); }
                failed
            }}
        }
        let failed = match self {
            Self::CleanInvalidate => maintain!("dc civac"),
            Self::InvalidateInstruction => maintain!("ic ivau"),
            Self::CleanPersist => maintain!("sys 3, c7, c12, 1"),
            Self::CleanDeepPersist => maintain!("sys 3, c7, c13, 1"),
        };
        if failed == 0 { CacheAccess::Done } else { CacheAccess::Fault }
    }
}
