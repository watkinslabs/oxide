use super::*;

fn resolve(path: &str) -> Option<String> { sched::nt_object::resolve_symbolic_links(path).ok() }

#[test]
fn dos_mailslot_names_reach_the_device_and_the_rest_is_one_name() {
    assert_eq!(classify(None, "\\??\\MAILSLOT\\wine_mailslot_test", resolve),
        Some(MailslotTarget::Slot("\\Device\\MailSlot\\wine_mailslot_test".into())));
    assert_eq!(classify(None, "\\??\\MAILSLOT\\R:\\FRED", resolve), Some(MailslotTarget::Slot("\\Device\\MailSlot\\R:\\FRED".into())));
    assert_eq!(classify(None, "\\??\\mailslot\\", resolve), Some(MailslotTarget::Device));
    assert_eq!(classify(Some("\\Device\\MailSlot"), "box", resolve), Some(MailslotTarget::Slot("\\Device\\MailSlot\\box".into())));
}

#[test]
fn a_create_off_the_device_is_an_invalid_name() {
    // `CreateMailslot("blah")` reaches the service as a drive path.
    assert_eq!(classify(None, "\\??\\C:\\windows\\blah", resolve), None);
    assert_eq!(create_path(classify(None, "\\??\\C:\\windows\\blah", resolve)), Err(0xc000_0033));
    assert_eq!(create_path(Some(MailslotTarget::Device)), Err(0xc000_0033));
    assert_eq!(create_path(classify(None, "\\??\\MAILSLOT\\x", resolve)).as_deref(), Ok("\\Device\\MailSlot\\x"));
}

#[test]
fn the_mailslot_handle_reads_and_a_writer_writes_only() {
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    assert_eq!(reader_access(GENERIC_READ | SYNCHRONIZE), 0x0012_0089);
    assert_eq!(reader_access(GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE), 0x0012_0089, "no write right survives");
    assert_eq!(writer_access(GENERIC_READ | GENERIC_WRITE), 0x0012_0116, "no read right survives");
    assert_eq!(writer_access(GENERIC_READ) & 0x0001, 0);
}

#[test]
fn timeouts_none_zero_and_finite() {
    assert_eq!(read_timeout(None), -1);
    assert_eq!(read_timeout(Some(0)), 0);
    assert_eq!(read_deadline(-1, |_| Some(5)), 0, "none waits forever");
    assert_eq!(read_deadline(0, |_| Some(5)), 0, "zero fails before any wait");
    assert_eq!(read_deadline(-10_000_000, |due| (due == -10_000_000).then_some(77)), 77);
    assert_eq!(read_deadline(i64::MAX, |_| None), 0, "forever as an absolute time");
}

#[test]
fn query_needs_the_whole_record_then_the_mailslot_handle() {
    assert_eq!(admit_query(true, 23), Err(STATUS_INFO_LENGTH_MISMATCH));
    assert_eq!(admit_query(false, 23), Err(STATUS_INFO_LENGTH_MISMATCH));
    assert_eq!(admit_query(false, 24), Err(STATUS_NOT_IMPLEMENTED));
    assert_eq!(admit_query(true, 24), Ok(()));
}
