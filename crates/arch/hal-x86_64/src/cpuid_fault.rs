// CPUID faulting, the substrate behind `arch_prctl(ARCH_SET_CPUID)`.
// Support is the `CPUID_FAULT` capability, set by vendor init (`cpucaps`):
//   Intel — `PLATFORM_INFO[31]`, armed by `MISC_FEATURES_ENABLES[0]`.
//   AMD   — `GP_ON_USER_CPUID`, armed by `K7_HWCR[35]`.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::cpucaps::{self, feature::CPUID_FAULT, Vendor};
use crate::msr as m;

/// Per-CPU software copy of Intel `MISC_FEATURES_ENABLES`: Intel init resets
/// it to the bits it enables and writes the MSR from it; the CPUID-fault
/// toggle edits it and writes the MSR from it. Never read back from hardware.
static MISC_SHADOW: [AtomicU64; hal::MAX_CPUS] = [const { AtomicU64::new(0) }; hal::MAX_CPUS];

/// Install `cpu`'s shadow (Intel init, before that CPU runs user code). # C: O(1)
pub fn set_misc_features_shadow(cpu: u32, v: u64) {
    if let Some(s) = MISC_SHADOW.get(cpu as usize) { s.store(v, Relaxed); }
}

/// `cpu`'s shadow. # C: O(1)
pub fn misc_features_shadow(cpu: u32) -> u64 { MISC_SHADOW.get(cpu as usize).map_or(0, |s| s.load(Relaxed)) }

/// Shadow with the CPUID-fault bit set to `on`; every other bit kept. # C: O(1)
pub const fn misc_features_with_fault(shadow: u64, on: bool) -> u64 {
    if on { shadow | m::MISC_FEATURES_ENABLES_CPUID_FAULT } else { shadow & !m::MISC_FEATURES_ENABLES_CPUID_FAULT }
}

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
fn this_cpu() -> u32 { <crate::X86CpuOps as hal::CpuOps>::current_cpu() }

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
        return match cpuid_fault_kind() {
            CPUID_FAULT_INTEL => misc_features_shadow(this_cpu()) & m::MISC_FEATURES_ENABLES_CPUID_FAULT != 0,
            // SAFETY: the capability record admits the AMD MSR before it is read.
            CPUID_FAULT_AMD => (unsafe { crate::cpu::rdmsr(m::K7_HWCR) }) & m::K7_HWCR_CPUID_USER_DIS != 0,
            _ => false,
        };
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { false }
}

/// Program this CPU so ring-3 `cpuid` does (`on`) or does not raise #GP.
///
/// Intel: the per-CPU shadow is edited and written whole, so the other
/// enables Intel init set (`RING3MWAIT`) survive. AMD: read-modify-write of
/// `HWCR`, which carries erratum workarounds beside the arming bit.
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
        match cpuid_fault_kind() {
            CPUID_FAULT_INTEL => {
                let cpu = this_cpu();
                let v = misc_features_with_fault(misc_features_shadow(cpu), on);
                set_misc_features_shadow(cpu, v);
                // SAFETY: `CPUID_FAULT` was set by Intel init only after the
                // MSR was enumerated; per fn contract CPL=0, preempt-off.
                unsafe { wrmsr(m::MISC_FEATURES_ENABLES, v); }
            }
            CPUID_FAULT_AMD => {
                // SAFETY: as above, AMD init enumerated the arming bit.
                unsafe {
                    let prev = rdmsr(m::K7_HWCR);
                    wrmsr(m::K7_HWCR, if on { prev | m::K7_HWCR_CPUID_USER_DIS } else { prev & !m::K7_HWCR_CPUID_USER_DIS });
                }
            }
            _ => {}
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = on; }
}
