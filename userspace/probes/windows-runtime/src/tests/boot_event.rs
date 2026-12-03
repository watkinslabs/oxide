use super::*;

/// The create status alone decides: created runs setup, an existing name
/// waits for the running generation's setup, a failure skips it.
#[test]
fn the_boot_event_create_status_decides_the_setup() {
    assert_eq!(step(STATUS_SUCCESS), Step::RunSetup);
    assert_eq!(step(STATUS_OBJECT_NAME_EXISTS), Step::AwaitSetup);
    for status in [0xc000_0034u64, 0xc000_000d, 0xc000_0024, u64::MAX, STATUS_TIMEOUT] {
        assert_eq!(step(status), Step::NoEvent, "{status:#x}");
    }
}

#[test]
fn the_boot_event_lives_under_kernel_objects() {
    assert_eq!(BOOT_EVENT, "\\KernelObjects\\__wineboot_event");
}

/// The records the kernel reads: x64 `OBJECT_ATTRIBUTES` (attributes word at
/// 24, name pointer at 16) and `UNICODE_STRING` (buffer at 8).
#[test]
fn object_attribute_records_have_the_x64_layout() {
    assert_eq!(core::mem::size_of::<ObjectAttributes>(), OBJECT_ATTRIBUTES_BYTES as usize);
    assert_eq!(core::mem::offset_of!(ObjectAttributes, name), 16);
    assert_eq!(core::mem::offset_of!(ObjectAttributes, attributes), 24);
    assert_eq!(core::mem::size_of::<UnicodeString>(), 16);
    assert_eq!(core::mem::offset_of!(UnicodeString, buffer), 8);
}

/// On a kernel without the NT personality the create fails and the launch
/// proceeds without setup rather than running it every time.
#[test]
fn a_kernel_without_the_event_service_skips_setup() {
    let (event, status) = BootEvent::open();
    assert!(event.is_none());
    assert_eq!(step(status), Step::NoEvent);
}
