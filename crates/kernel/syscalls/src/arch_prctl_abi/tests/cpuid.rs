use crate::arch_prctl_abi::cpuid::*;
use syscall::errno::Errno;

#[test]
fn get_cpuid_mode_reports_per_task_state_not_a_constant() {
    assert_eq!(get_cpuid_mode(false), 1, "cpuid executable -> 1");
    assert_eq!(get_cpuid_mode(true), 0, "cpuid faulting -> 0");
}

#[test]
fn set_cpuid_is_enodev_without_the_capability() {
    for enable in [false, true] {
        for cur in [false, true] {
            assert_eq!(set_cpuid_mode(CpuidFaultMsr::None, enable, cur), CpuidModeChange::Enodev);
        }
    }
    assert_eq!(enodev(), -(Errno::Enodev.as_i32() as i64));
}

#[test]
fn set_cpuid_arms_the_msr_only_when_the_flag_actually_flips() {
    // Linux `disable_cpuid()` writes the MSR only if
    // `test_and_set_thread_flag(TIF_NOCPUID)` returned 0.
    for msr in [CpuidFaultMsr::Intel, CpuidFaultMsr::Amd] {
        assert_eq!(set_cpuid_mode(msr, false, false), CpuidModeChange::Arm { nocpuid: true });
        assert_eq!(set_cpuid_mode(msr, false, true), CpuidModeChange::AlreadySet);
        assert_eq!(set_cpuid_mode(msr, true, true), CpuidModeChange::Arm { nocpuid: false });
        assert_eq!(set_cpuid_mode(msr, true, false), CpuidModeChange::AlreadySet);
    }
}

#[test]
fn set_then_get_cpuid_round_trips() {
    // The whole point of holding the mode per task: what SET stored is what
    // GET reports back. A hard-coded GET breaks exactly this.
    let mut nocpuid = false;
    assert_eq!(get_cpuid_mode(nocpuid), 1);
    match set_cpuid_mode(CpuidFaultMsr::Intel, false, nocpuid) {
        CpuidModeChange::Arm { nocpuid: n } => nocpuid = n,
        other => panic!("expected Arm, got {other:?}"),
    }
    assert_eq!(get_cpuid_mode(nocpuid), 0, "after ARCH_SET_CPUID(0)");
    match set_cpuid_mode(CpuidFaultMsr::Intel, true, nocpuid) {
        CpuidModeChange::Arm { nocpuid: n } => nocpuid = n,
        other => panic!("expected Arm, got {other:?}"),
    }
    assert_eq!(get_cpuid_mode(nocpuid), 1, "after ARCH_SET_CPUID(1)");
}

#[test]
fn exec_re_enables_cpuid() {
    // Linux `arch_setup_new_exec()` clears TIF_NOCPUID unconditionally, so a
    // setuid helper cannot inherit a faulting `cpuid` from its caller.
    assert!(!nocpuid_after_exec());
    assert_eq!(get_cpuid_mode(nocpuid_after_exec()), 1);
}

#[test]
fn cpuid_fault_msr_supported_predicate() {
    assert!(!CpuidFaultMsr::None.supported());
    assert!(CpuidFaultMsr::Intel.supported());
    assert!(CpuidFaultMsr::Amd.supported());
}
