//! `NtUserEnumDisplayDevices`: the display sources (an empty device name) and
//! each source's monitors (the source's name). The answer is an NTSTATUS,
//! which user32 turns into its BOOL; a record field is written only when
//! the caller's `cb` covers it.
use super::devmode::*;

pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
/// `EDD_GET_DEVICE_INTERFACE_NAME`: DeviceID carries the device interface path.
pub(crate) const EDD_GET_DEVICE_INTERFACE_NAME: u32 = 0x0000_0001;
/// Monitor `StateFlags`: attached to its source and active.
pub(crate) const DISPLAY_DEVICE_ACTIVE: u32 = 0x0000_0001;
pub(crate) const DISPLAY_DEVICE_ATTACHED: u32 = 0x0000_0002;
/// Longest device name a query compares (`DISPLAY_DEVICEW.DeviceName`).
pub(crate) const MAX_DEVICE_NAME_CHARS: usize = DEVMODE_NAME_CHARS;

/// The one source this kernel presents and its one monitor.
pub(crate) const SOURCE_NAME: &str = "\\\\.\\DISPLAY1";
const SOURCE_STRING: &str = "Display";
const SOURCE_STATE: u32 = DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE | DISPLAY_DEVICE_VGA_COMPATIBLE;
const MONITOR_NAME: &str = "\\\\.\\DISPLAY1\\Monitor0";
const MONITOR_STRING: &str = "Generic Non-PnP Monitor";
const MONITOR_ID: &str = "MONITOR\\Default_Monitor\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000";
const MONITOR_KEY: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000";
pub(crate) const MONITOR_INTERFACE: &str = "\\\\?\\DISPLAY#Default_Monitor#4&17f0ff54&0&UID0#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}";

/// Which record a query names: a source by index, or a monitor of the named source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Device { Source, Monitor }

/// Resolve `device` (UTF-16, empty for the sources) and `index`. # C: O(name)
pub(crate) fn find(device: &[u16], index: u32) -> Option<Device> {
    if index != 0 { return None; }
    if device.is_empty() { return Some(Device::Source); }
    let matches = device.len() == SOURCE_NAME.len()
        && device.iter().zip(SOURCE_NAME.encode_utf16()).all(|(a, b)| lower(*a) == lower(b));
    matches.then_some(Device::Monitor)
}

fn lower(c: u16) -> u16 { if (b'A' as u16..=b'Z' as u16).contains(&c) { c + 32 } else { c } }

/// The `DISPLAY_DEVICEW` text and flags of `found`. # C: O(1)
pub(crate) fn record(found: Device, flags: u32) -> [u8; DISPLAY_DEVICE_BYTES] {
    let wide = |text: &str| -> alloc::vec::Vec<u16> { text.encode_utf16().collect() };
    let mut bytes = [0u8; DISPLAY_DEVICE_BYTES];
    let interface = flags & EDD_GET_DEVICE_INTERFACE_NAME != 0;
    match found {
        Device::Source => encode_device(&mut bytes, &wide(SOURCE_NAME), &wide(SOURCE_STRING),
            &wide(if interface { "" } else { SOURCE_NAME }), &wide(SOURCE_NAME), SOURCE_STATE),
        Device::Monitor => encode_device(&mut bytes, &wide(MONITOR_NAME), &wide(MONITOR_STRING),
            &wide(if interface { MONITOR_INTERFACE } else { MONITOR_ID }), &wide(MONITOR_KEY),
            DISPLAY_DEVICE_ATTACHED | DISPLAY_DEVICE_ACTIVE),
    }
    bytes
}

/// Byte ranges (after `cb`) of the fields a `cb`-byte record covers, in
/// record order: a field is written whole or not at all. # C: O(1)
pub(crate) fn covered_fields(cb: u32) -> impl Iterator<Item = (usize, usize)> {
    const FIELDS: [(usize, usize); 5] = [
        (DISPLAY_DEVICE_NAME, DEVMODE_NAME_CHARS * 2),
        (DISPLAY_DEVICE_STRING, DISPLAY_DEVICE_STRING_CHARS * 2),
        (DISPLAY_DEVICE_STATE_FLAGS, 4),
        (DISPLAY_DEVICE_ID, DISPLAY_DEVICE_STRING_CHARS * 2),
        (DISPLAY_DEVICE_KEY, DISPLAY_DEVICE_STRING_CHARS * 2),
    ];
    FIELDS.into_iter().filter(move |(offset, len)| cb as usize >= offset + len)
}

#[cfg(test)]
#[path = "../tests/display_devices.rs"]
mod tests;
