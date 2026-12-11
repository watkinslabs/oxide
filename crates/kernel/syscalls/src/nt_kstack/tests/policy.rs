// Conversion decision, stack-margin refusals and their error ordering
// (`31fd§8`).
use super::*;

const WINDOW: u64 = 0x1000 | 0x42;

#[test]
fn the_first_window_service_on_a_thread_stack_converts() {
    assert_eq!(on_entry(WINDOW, true, StackSize::Thread, || true), Entry::Convert);
    assert_eq!(on_entry(0x1fff, true, StackSize::Thread, || true), Entry::Convert, "last slot of the table");
}

#[test]
fn a_large_entry_stack_never_converts_again() {
    assert_eq!(on_entry(WINDOW, true, StackSize::Large, || panic!("not asked")), Entry::Proceed);
}

#[test]
fn only_the_window_table_converts() {
    for nr in [0u64, 0x0fff, 0x2000, 0x3000, 1 << 32 | 0x1042, syscall::nrs::NR_GETTID] {
        assert_eq!(on_entry(nr, true, StackSize::Thread, || panic!("not asked")), Entry::Proceed, "nr {nr:#x}");
    }
}

#[test]
fn a_task_without_nt_personality_or_an_unclaimed_word_proceeds() {
    assert_eq!(on_entry(WINDOW, false, StackSize::Thread, || panic!("not asked")), Entry::Proceed);
    assert_eq!(on_entry(WINDOW, true, StackSize::Thread, || false), Entry::Proceed);
}

#[test]
fn a_callout_is_refused_below_its_reserve_with_stack_overflow() {
    assert_eq!(admit_callout(true, CALLOUT_RESERVE), Ok(()));
    assert_eq!(admit_callout(true, CALLOUT_RESERVE - 1), Err(STATUS_STACK_OVERFLOW));
    assert_eq!(admit_callout(true, usize::MAX), Ok(()), "off the window (boot/idle) is not judged");
}

#[test]
fn a_non_nt_caller_is_refused_before_the_stack_is_judged() {
    assert_eq!(admit_callout(false, 0), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(admit_callout(false, usize::MAX), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn a_kernel_window_procedure_needs_one_page_left() {
    assert!(admits_server_proc(4096));
    assert!(!admits_server_proc(4095));
    assert!(!admits_server_proc(0));
}

#[test]
fn the_callout_reserve_fits_on_a_thread_stack_and_the_codes_are_the_reference_values() {
    assert!(CALLOUT_RESERVE < StackSize::Thread.bytes());
    assert_eq!(STATUS_STACK_OVERFLOW, 0xc000_00fd);
    assert_eq!(STATUS_NO_MEMORY, 0xc000_0017);
}
