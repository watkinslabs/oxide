//! x86 fixed-hardware ACPI performance-state access.

use crate::msr as m;

/// Fixed-hardware interface the processor advertises for ACPI P-state control.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PstateBackend { Intel, Amd }

/// `IA32_PERF_CTL` target-ratio field and AMD `PERF_CTL` P-state index.
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const INTEL_CONTROL_MASK: u64 = 0xffff;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const AMD_CONTROL_MASK: u64 = 0x7;

/// Backend from the capability record: Enhanced SpeedStep selects the
/// Intel MSR, hardware P-states the AMD MSR. # C: O(1)
pub fn backend_of(est: bool, hw_pstate: bool) -> Option<PstateBackend> {
    if est { Some(PstateBackend::Intel) } else if hw_pstate { Some(PstateBackend::Amd) } else { None }
}

/// ACPI fixed-hardware P-state backend this CPU advertises, if any. # C: O(1)
pub fn pstate_backend() -> Option<PstateBackend> {
    use crate::cpucaps::{has, feature::{EST, HW_PSTATE}};
    backend_of(has(EST), has(HW_PSTATE))
}

/// Program one control value through an already-validated fixed-hardware
/// backend. Returns false outside the kernel target. # C: O(1)
pub fn write_pstate(backend: PstateBackend, control: u32) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        use crate::cpu::{rdmsr, wrmsr};
        // SAFETY: `pstate_backend` admitted the selected vendor feature, so
        // its performance-control MSR exists and this runs at kernel CPL.
        unsafe {
            match backend {
                PstateBackend::Intel => {
                    let previous = rdmsr(m::IA32_PERF_CTL);
                    wrmsr(m::IA32_PERF_CTL, (previous & !INTEL_CONTROL_MASK)
                        | (u64::from(control) & INTEL_CONTROL_MASK));
                }
                PstateBackend::Amd => wrmsr(m::AMD_PERF_CTL, u64::from(control)),
            }
        }
        return true;
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = (backend, control); false }
}

/// Read the control value through an already-validated fixed-hardware
/// backend. `None` outside the kernel target. # C: O(1)
pub fn read_pstate(backend: PstateBackend) -> Option<u32> {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        use crate::cpu::rdmsr;
        // SAFETY: `pstate_backend` admitted the selected vendor feature, so
        // its performance-control MSR exists and this runs at kernel CPL.
        let value = unsafe {
            match backend {
                PstateBackend::Intel => rdmsr(m::IA32_PERF_CTL) & INTEL_CONTROL_MASK,
                PstateBackend::Amd => rdmsr(m::AMD_PERF_CTL) & AMD_CONTROL_MASK,
            }
        };
        return u32::try_from(value).ok();
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = (backend, m::IA32_PERF_CTL); None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpucaps::feature::{EST, HW_PSTATE};

    #[test]
    fn est_selects_the_intel_backend_and_hw_pstate_the_amd_backend() {
        assert_eq!(backend_of(true, false), Some(PstateBackend::Intel));
        assert_eq!(backend_of(false, true), Some(PstateBackend::Amd));
        assert_eq!(backend_of(true, true), Some(PstateBackend::Intel));
        assert_eq!(backend_of(false, false), None);
    }

    #[test]
    fn backend_bits_come_from_the_decoded_record() {
        // EST is CPUID.1 ECX bit 7; HW_PSTATE is CPUID.8000_0007h EDX bit 7.
        let c = crate::cpucaps::decode::decode(|l, _| match l {
            0 => (1, 0, 0, 0), 1 => (0, 0, 1 << 7, 0),
            0x8000_0000 => (0x8000_0007, 0, 0, 0), 0x8000_0007 => (0, 0, 0, 1 << 7),
            _ => (0, 0, 0, 0),
        });
        assert!(c.has(EST) && c.has(HW_PSTATE));
        let none = crate::cpucaps::decode::decode(|l, _| if l == 0 { (1, 0, 0, 0) } else { (0, 0, 0, 0) });
        assert!(!none.has(EST) && !none.has(HW_PSTATE));
    }
}
