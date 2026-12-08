// `ARCH_GET_CPUID` / `ARCH_SET_CPUID` rules — Linux `get_cpuid_mode()`,
// `set_cpuid_mode()`, `enable_cpuid()`, `disable_cpuid()`.
//
// Ungated on purpose: the slot file is kernel-only, so a rule written there
// is never compiled by `cargo test`. The arming MSRs and their bits belong
// to the HAL CPUID-faulting owner (`hal_x86_64::set_cpuid_faulting`).

use syscall::errno::Errno;

/// Which vendor mechanism arms CPUID faulting on this CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuidFaultMsr {
    /// No mechanism — `X86_FEATURE_CPUID_FAULT` is clear.
    None,
    /// Intel: `MSR_MISC_FEATURES_ENABLES[0]`, gated on `MSR_PLATFORM_INFO[31]`.
    Intel,
    /// AMD: `MSR_K7_HWCR[35]`, gated on `X86_FEATURE_GP_ON_USER_CPUID`.
    Amd,
}

impl CpuidFaultMsr {
    /// Whether `boot_cpu_has(X86_FEATURE_CPUID_FAULT)` would be true.
    /// # C: O(1)
    pub fn supported(self) -> bool { !matches!(self, CpuidFaultMsr::None) }
}

/// Linux `get_cpuid_mode()` — `!test_thread_flag(TIF_NOCPUID)`. 1 means
/// user-mode `cpuid` executes; 0 means it faults.
///
/// The answer is per-TASK state, not a CPU capability: a task that never
/// called `ARCH_SET_CPUID(0)` reads 1 even on a CPU that can fault, and a
/// task that did reads 0. Reporting a constant would make the round-trip
/// `arch_prctl(ARCH_SET_CPUID, 0); arch_prctl(ARCH_GET_CPUID)` lie.
/// # C: O(1)
pub fn get_cpuid_mode(nocpuid: bool) -> i64 { if nocpuid { 0 } else { 1 } }

/// What `set_cpuid_mode` asks the caller to do to the live CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuidModeChange {
    /// `-ENODEV`: `!boot_cpu_has(X86_FEATURE_CPUID_FAULT)`.
    Enodev,
    /// The requested mode already holds; Linux's `test_and_set_thread_flag`
    /// returned the same value, so no MSR write happens.
    AlreadySet,
    /// Store `nocpuid` in the task AND write the vendor MSR with this arming
    /// state, synchronously, before returning to user.
    Arm { nocpuid: bool },
}

/// Linux `set_cpuid_mode()`:
/// `if (!boot_cpu_has(X86_FEATURE_CPUID_FAULT)) return -ENODEV;` then
/// `enable_cpuid()` / `disable_cpuid()`, each of which flips the MSR only
/// when the thread flag actually changed.
///
/// `no_new_privs` does NOT gate this: CPUID faulting removes a capability
/// from the task rather than granting one, and Linux applies no credential
/// or `nnp` check on either sub-code. A port that added one would break
/// seccomp-confined runtimes that disable `cpuid` for determinism.
/// # C: O(1)
pub fn set_cpuid_mode(msr: CpuidFaultMsr, enable: bool, cur_nocpuid: bool) -> CpuidModeChange {
    if !msr.supported() { return CpuidModeChange::Enodev; }
    let want_nocpuid = !enable;
    if want_nocpuid == cur_nocpuid { return CpuidModeChange::AlreadySet; }
    CpuidModeChange::Arm { nocpuid: want_nocpuid }
}

/// The errno `CpuidModeChange::Enodev` encodes, as a syscall return value.
/// # C: O(1)
pub fn enodev() -> i64 { -(Errno::Enodev.as_i32() as i64) }

/// Linux `arch_setup_new_exec()`: "If cpuid was previously disabled for this
/// task, re-enable it." A fresh exec image never inherits the fault.
/// # C: O(1)
pub fn nocpuid_after_exec() -> bool { false }
