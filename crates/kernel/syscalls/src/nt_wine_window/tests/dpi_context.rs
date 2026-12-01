use super::*;

#[test]
fn the_unaware_context_matches_the_packed_layout() {
    assert_eq!(UNAWARE, 0x6010);
    assert_eq!(make(1, 1, 96, 0), 0x6011);
    assert_eq!(make(2, 2, 0, 0), 0x0022);
}

#[test]
fn an_unset_process_is_unaware_and_other_processes_are_not_reported() {
    assert_eq!(get(0, 0), UNAWARE);
    assert_eq!(get(0, CURRENT_PROCESS), UNAWARE);
    assert_eq!(get(0x6011, CURRENT_PROCESS), 0x6011);
    assert_eq!(get(0x6011, 0), 0x6011);
    assert_eq!(get(0x6011, 0x1234), UNAWARE);
}

#[test]
fn validity_follows_awareness() {
    assert!(is_valid(UNAWARE, 96));
    assert!(is_valid(UNAWARE | 0x8000_0000, 96));
    assert!(!is_valid(UNAWARE | 0x0002_0000, 96));
    assert!(!is_valid(make(0, 2, 96, 0), 96));
    assert!(!is_valid(make(0, 1, 120, 0), 96));
    assert!(is_valid(make(1, 1, 120, 0), 120));
    assert!(!is_valid(make(1, 1, 96, 0), 120));
    assert!(is_valid(make(1, 1, 96, 0), 0));
    assert!(!is_valid(make(1, 1, 120, 0x4000_0000), 120));
    assert!(is_valid(make(2, 1, 0, 0), 96));
    assert!(is_valid(make(2, 2, 0, 0), 96));
    assert!(!is_valid(make(2, 3, 0, 0), 96));
    assert!(!is_valid(make(2, 1, 96, 0), 96));
    assert!(!is_valid(make(3, 1, 0, 0), 96));
    assert!(!is_valid(0xc000_001c, 96));
}

#[test]
fn the_context_is_set_once() {
    let mut stored = 0;
    assert_eq!(set(&mut stored, 0xc000_001c, 96), Err(ERROR_INVALID_PARAMETER));
    assert_eq!(stored, 0);
    assert_eq!(set(&mut stored, make(1, 1, 96, 0), 96), Ok(()));
    assert_eq!(stored, 0x6011);
    assert_eq!(set(&mut stored, UNAWARE, 96), Err(ERROR_ACCESS_DENIED));
    assert_eq!(stored, 0x6011);
    assert_eq!(get(stored, CURRENT_PROCESS), 0x6011);
}

#[test]
fn a_thread_runs_under_its_override_then_the_process_then_unaware() {
    assert_eq!(thread_context(0, 0), UNAWARE);
    assert_eq!(thread_context(0, 0x6011), 0x6011);
    assert_eq!(thread_context(0x22, 0x6011), 0x22);
    assert_eq!(previous_thread_context(0, 0), UNAWARE | FLAG_PROCESS);
    assert_eq!(previous_thread_context(0, 0x6011), 0x6011 | FLAG_PROCESS);
    assert_eq!(previous_thread_context(0x22, 0x6011), 0x22);
}

#[test]
fn creation_narrows_per_monitor_v2_to_v1_and_keeps_the_rest() {
    assert_eq!(creation_context(make(2, 2, 0, 0)), PER_MONITOR_AWARE);
    assert_eq!(creation_context(PER_MONITOR_AWARE), PER_MONITOR_AWARE);
    assert_eq!(creation_context(UNAWARE), UNAWARE);
    assert_eq!(creation_context(make(1, 1, 144, 0)), make(1, 1, 144, 0));
}

#[test]
fn a_window_reports_its_context_dpi_unless_per_monitor() {
    assert_eq!(window_dpi(UNAWARE, 144), 96);
    assert_eq!(window_dpi(make(1, 1, 120, 0), 144), 120);
    assert_eq!(window_dpi(PER_MONITOR_AWARE, 144), 144);
    assert_eq!(window_dpi(0, 144), 0);
}

#[test]
fn a_thread_set_answers_the_word_to_store_and_the_previous_context() {
    assert_eq!(set_thread(0, 0x6011, 0x22, 96), Ok((0x22, 0x6011 | FLAG_PROCESS)));
    assert_eq!(set_thread(0x22, 0x6011, UNAWARE | FLAG_PROCESS, 96), Ok((0, 0x22)));
    assert_eq!(set_thread(0x22, 0, 0xc000_001c, 96), Err(ERROR_INVALID_PARAMETER));
    // The override lives in the client-info word user32 reads directly.
    assert_eq!(THREAD_INFO_DPI_CONTEXT, 12);
}
