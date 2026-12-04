//! Display-device enumeration: the walk user32 drives ends, sources then monitors.
use super::*;

fn utf16(text: &str) -> alloc::vec::Vec<u16> { text.encode_utf16().collect() }
fn field(bytes: &[u8], offset: usize, chars: usize) -> alloc::string::String {
    let units: alloc::vec::Vec<u16> = (0..chars).map(|i| u16::from_le_bytes([bytes[offset + 2 * i], bytes[offset + 2 * i + 1]]))
        .take_while(|unit| *unit != 0).collect();
    alloc::string::String::from_utf16(&units).unwrap()
}

/// `EnumDisplayDevices(NULL, i)` loops until a call fails: index 1 must fail,
/// and so must any index under the source's monitors past the first.
#[test]
fn enumeration_ends_after_the_one_source_and_monitor() {
    assert_eq!(find(&[], 0), Some(Device::Source));
    assert_eq!(find(&[], 1), None);
    assert_eq!(find(&utf16("\\\\.\\DISPLAY1"), 0), Some(Device::Monitor));
    assert_eq!(find(&utf16("\\\\.\\display1"), 0), Some(Device::Monitor));
    assert_eq!(find(&utf16("\\\\.\\DISPLAY1"), 1), None);
    assert_eq!(find(&utf16("\\\\.\\DISPLAY2"), 0), None);
    assert_eq!(find(&utf16("\\\\.\\DISPLAY1\\Monitor0"), 0), None);
}

#[test]
fn records_name_the_source_and_its_monitor() {
    let source = record(Device::Source, 0);
    assert_eq!(field(&source, DISPLAY_DEVICE_NAME, 32), "\\\\.\\DISPLAY1");
    let flags = u32::from_le_bytes(source[DISPLAY_DEVICE_STATE_FLAGS..DISPLAY_DEVICE_STATE_FLAGS + 4].try_into().unwrap());
    assert_eq!(flags, DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE | DISPLAY_DEVICE_VGA_COMPATIBLE);
    assert_eq!(field(&record(Device::Source, EDD_GET_DEVICE_INTERFACE_NAME), DISPLAY_DEVICE_ID, 128), "");
    let monitor = record(Device::Monitor, 0);
    assert_eq!(field(&monitor, DISPLAY_DEVICE_NAME, 32), "\\\\.\\DISPLAY1\\Monitor0");
    assert_eq!(field(&monitor, DISPLAY_DEVICE_STRING, 128), "Generic Non-PnP Monitor");
    assert!(field(&monitor, DISPLAY_DEVICE_ID, 128).starts_with("MONITOR\\Default_Monitor\\"));
    assert!(field(&record(Device::Monitor, EDD_GET_DEVICE_INTERFACE_NAME), DISPLAY_DEVICE_ID, 128).starts_with("\\\\?\\DISPLAY#"));
    let flags = u32::from_le_bytes(monitor[DISPLAY_DEVICE_STATE_FLAGS..DISPLAY_DEVICE_STATE_FLAGS + 4].try_into().unwrap());
    assert_eq!(flags, DISPLAY_DEVICE_ATTACHED | DISPLAY_DEVICE_ACTIVE);
}

/// A field is written only when `cb` covers it whole.
#[test]
fn fields_follow_the_callers_record_size() {
    assert_eq!(covered_fields(4).count(), 0);
    assert_eq!(covered_fields(68).collect::<alloc::vec::Vec<_>>(), [(DISPLAY_DEVICE_NAME, 64)]);
    assert_eq!(covered_fields(328).count(), 3);
    assert_eq!(covered_fields(DISPLAY_DEVICE_BYTES as u32).count(), 5);
}
