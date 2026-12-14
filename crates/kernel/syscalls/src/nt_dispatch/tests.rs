use super::*;
#[test]
fn only_an_error_status_inside_the_report_budget_is_traced() {
    // The four statuses the load sequence can answer with.
    assert!(status_reportable(0xc000_000d, 0), "an invalid-parameter refusal is reported");
    assert!(status_reportable(0xc000_0034, 0), "a name-not-found refusal is reported");
    assert!(!status_reportable(0, 0), "success is not a refusal");
    assert!(!status_reportable(0x4000_0003, 0), "a view away from the preferred base is not a refusal");
    assert!(!status_reportable(0x8000_0005, 0), "a warning left a usable result behind");
    assert!(status_reportable(0xc000_000d, MAX_REPORTED_STATUSES - 1));
    assert!(!status_reportable(0xc000_000d, MAX_REPORTED_STATUSES), "the budget bounds the burst");
}

#[test]
fn untagged_linux_entry_is_not_an_nt_call() {
    let args = SyscallArgs { a0: 1, a1: 2, a2: 3, a3: 4, a4: 5, a5: 6 };
    assert_eq!(decode_entry(0, args), None);
    assert_eq!(decode_entry(9, args), None);
}
#[test]
fn tagged_entry_preserves_the_abi_register_block() {
    let args = SyscallArgs { a0: 1, a1: 2, a2: 3, a3: 4, a4: 5, a5: 6 };
    let call = decode_entry(nt::NT_SERVICE_NAMESPACE | 0, args).unwrap();
    assert_eq!(call.service, nt::NtService::AllocateVirtualMemory);
    assert_eq!(call.args, args);
}
#[test]
fn map_view_ex_allows_ignored_parameters_when_count_is_zero() {
    assert!(map_view_ex_parameters_admitted(0, 0));
    assert!(map_view_ex_parameters_admitted(0x1000, 0));
    assert!(!map_view_ex_parameters_admitted(0, 1));
    assert!(map_view_ex_parameters_admitted(0x1000, 1));
}
#[test]
fn the_extended_parameter_count_is_the_low_half_of_its_frame_word() {
    // The ninth argument is a ULONG stored into a frame word with a
    // 32-bit store; a caller passing no extended parameters leaves the
    // word's upper half holding whatever the frame held before it.
    assert!(map_view_ex_parameters_admitted(0, 0x7fff_1234_0000_0000),
        "a zero count under a stale upper half is still no extended parameters");
    assert!(map_view_ex_parameters_admitted(0x2000, 0x7fff_1234_0000_0001),
        "one real entry is admitted from the low count half");
}
#[test]
fn create_section_ex_ignores_parameter_pointer_and_count() {
    assert!(create_section_ex_parameters_admitted(0, 0));
    assert!(create_section_ex_parameters_admitted(0, 1));
    assert!(create_section_ex_parameters_admitted(0x1000, 1));
}

#[test]
fn mapped_filename_text_is_utf16_and_nul_terminated() {
    let text = mapped_filename_text("C:\\windows\\ntdll.dll");
    assert_eq!(text.len() % 2, 0);
    assert_eq!(&text[text.len() - 2..], &[0, 0]);
    assert_eq!(u16::from_le_bytes([text[0], text[1]]), 'C' as u16);
}
