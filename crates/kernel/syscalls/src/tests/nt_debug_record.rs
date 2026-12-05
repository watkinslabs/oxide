use super::*;

fn u64_at(bytes: &[u8], at: usize) -> u64 { u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) }
fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }

#[test]
fn create_process_record_places_each_field() {
    let record = state_change(3, 0x40, 0x44, &Change::CreateProcess { process: 0x10, thread: 0x14, file: 0x18,
        base: 0x1_4000_0000, debug_offset: 0x200, debug_size: 0x30, start: 0x1_4000_1000 });
    assert_eq!((u32_at(&record, 0), u64_at(&record, 8), u64_at(&record, 16)), (3, 0x40, 0x44));
    assert_eq!((u64_at(&record, 24), u64_at(&record, 32), u64_at(&record, 48)), (0x10, 0x14, 0x18));
    assert_eq!((u64_at(&record, 56), u32_at(&record, 64), u32_at(&record, 68), u64_at(&record, 80)), (0x1_4000_0000, 0x200, 0x30, 0x1_4000_1000));
}

#[test]
fn exception_record_carries_at_most_fifteen_parameters_and_the_chance() {
    let params: Vec<u64> = (1..=20).collect();
    let record = state_change(6, 1, 2, &Change::Exception { first: true, code: 0x8000_0003, flags: 0, record: 0, address: 0x7000, params });
    assert_eq!((u32_at(&record, 24), u64_at(&record, 40), u32_at(&record, 48)), (0x8000_0003, 0x7000, 15));
    assert_eq!((u64_at(&record, 56), u64_at(&record, 56 + 8 * 14)), (1, 15));
    assert_eq!(u32_at(&record, 176), 1);
    let thread = state_change(2, 1, 2, &Change::CreateThread { thread: 0x20, start: 0x9000 });
    assert_eq!((u64_at(&thread, 24), u64_at(&thread, 40)), (0x20, 0x9000));
    let dll = state_change(9, 1, 2, &Change::LoadDll { file: 0x24, base: 0x18000_0000, debug_offset: 1, debug_size: 2, name: 0x5028 });
    assert_eq!((u64_at(&dll, 24), u64_at(&dll, 32), u32_at(&dll, 40), u32_at(&dll, 44), u64_at(&dll, 48)), (0x24, 0x18000_0000, 1, 2, 0x5028));
}

#[test]
fn set_information_admits_only_the_kill_flag_class() {
    assert_eq!(set_information(1, 4, 1, 1), Ok(1));
    assert_eq!(set_information(0, 4, 1, 1), Err((STATUS_INVALID_PARAMETER, false)));
    assert_eq!(set_information(1, 8, 1, 1), Err((STATUS_INFO_LENGTH_MISMATCH, true)));
    assert_eq!(set_information(1, 4, 2, 1), Err((STATUS_INVALID_PARAMETER, false)));
}

/// A continued or handled exception resumes undispatched; a reply-later or
/// not-handled one goes to the thread's own handlers.
#[test]
fn only_continue_and_handled_resume_undispatched() {
    assert!(continues(0x0001_0002) && continues(0x0001_0001));
    assert!(!continues(0x8001_0001) && !continues(0x4001_0001));
}
