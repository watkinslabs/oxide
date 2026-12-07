use super::*;

#[test]
fn a_linux_image_starts_null_and_a_windows_thread_with_the_user_data_selector() {
    assert_eq!(unpack(initial(false)), (0, 0));
    assert_eq!(unpack(initial(true)), (hal_x86_64::USER_DS, hal_x86_64::USER_DS));
    assert_eq!(hal_x86_64::USER_DS, 0x2b, "SS of a 64-bit user thread");
}

#[test]
fn a_switch_loads_only_when_either_side_holds_a_selector() {
    assert!(!switch_loads(0, 0));
    assert!(switch_loads(initial(true), 0), "a Windows thread's selectors do not leak to the next thread");
    assert!(switch_loads(0, initial(true)));
    assert!(switch_loads(pack(0, 0x2b), pack(0, 0)));
}

#[test]
fn start_image_records_the_pair_for_a_thread_not_running() {
    let task = Task::new(4044, "sel", crate::SchedClass::Normal { weight: 1024 });
    assert_eq!(task.security.data_selectors.load(Ordering::Relaxed), 0);
    start_image(&task, true);
    assert_eq!(unpack(task.security.data_selectors.load(Ordering::Relaxed)), (0x2b, 0x2b));
    start_image(&task, false);
    assert_eq!(task.security.data_selectors.load(Ordering::Relaxed), 0);
}
