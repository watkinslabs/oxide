// CPUID faulting, the substrate behind `arch_prctl(ARCH_SET_CPUID)`.
// Support is the `CPUID_FAULT` capability, set by vendor init (`cpucaps`):
//   Intel — `PLATFORM_INFO[31]`, armed by `MISC_FEATURES_ENABLES[0]`.
//   AMD   — `GP_ON_USER_CPUID`, armed by `K7_HWCR[35]`.

use crate::cpucaps::{self, feature::CPUID_FAULT, Vendor};

/// `cpuid_fault_kind()` results. Kept as plain integers so the ABI crate can
/// map them without this crate learning about syscall types.
pub const CPUID_FAULT_NONE:  u8 = 0;
pub const CPUID_FAULT_INTEL: u8 = 1;
pub const CPUID_FAULT_AMD:   u8 = 2;

/// Arming mechanism for `CPUID_FAULT`: the capability selects support, the
/// vendor selects the MSR. # C: O(1)
pub fn kind_of(supported: bool, vendor: Vendor) -> u8 {
    match (supported, vendor) {
        (true, Vendor::Intel) => CPUID_FAULT_INTEL,
        (true, Vendor::Amd) => CPUID_FAULT_AMD,
        _ => CPUID_FAULT_NONE,
    }
}

/// Which CPUID-faulting mechanism this system offers. `CPUID_FAULT_NONE`
/// is the condition `ARCH_SET_CPUID` answers ENODEV for. # C: O(1)
pub fn cpuid_fault_kind() -> u8 { kind_of(cpucaps::has(CPUID_FAULT), cpucaps::ident().vendor) }

/// # C: O(1)
pub fn cpuid_fault_supported() -> bool { cpuid_fault_kind() != CPUID_FAULT_NONE }

/// Whether this CPU currently traps ring-3 CPUID. This is CPU register state,
/// not policy: hibernation records it so the restored current thread cannot
/// briefly run with the restore kernel's setting.
/// # C: O(1)
pub fn cpuid_faulting_enabled() -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        use crate::cpu::rdmsr;
        use crate::msr as m;
        // SAFETY: the capability record admits the vendor MSR before it is
        // read; unsupported CPUs take the no-access arm.
        unsafe {
            return match cpuid_fault_kind() {
                CPUID_FAULT_INTEL => rdmsr(m::MISC_FEATURES_ENABLES) & m::MISC_FEATURES_ENABLES_CPUID_FAULT != 0,
                CPUID_FAULT_AMD => rdmsr(m::K7_HWCR) & m::K7_HWCR_CPUID_USER_DIS != 0,
                _ => false,
            };
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { false }
}

/// Program this CPU so ring-3 `cpuid` does (`on`) or does not raise #GP.
///
/// Read-modify-write in both vendor arms: the same MSRs carry unrelated
/// controls (`RING3MWAIT` on Intel, a pile of erratum workarounds on AMD),
/// and a blind write would clear whatever firmware or an earlier boot step
/// left there.
///
/// # SAFETY: privileged MSR access, legal at CPL=0. Caller must be running on
/// the CPU whose state is being changed, with preemption disabled, so the
/// MSR and the owning task's flag cannot diverge across a migration.
/// # C: O(1)
/// # Ctx: syscall or context-switch tail; preempt-off
pub unsafe fn set_cpuid_faulting(on: bool) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        use crate::cpu::{rdmsr, wrmsr};
        use crate::msr as m;
        let (msr, bit) = match cpuid_fault_kind() {
            CPUID_FAULT_INTEL => (m::MISC_FEATURES_ENABLES, m::MISC_FEATURES_ENABLES_CPUID_FAULT),
            CPUID_FAULT_AMD => (m::K7_HWCR, m::K7_HWCR_CPUID_USER_DIS),
            _ => return,
        };
        // SAFETY: `CPUID_FAULT` was set by vendor init only after this
        // vendor's arming MSR was enumerated; per fn contract CPL=0, preempt-off.
        unsafe {
            let prev = rdmsr(msr);
            wrmsr(msr, if on { prev | bit } else { prev & !bit });
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = on; }
}
