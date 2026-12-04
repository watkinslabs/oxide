//! Raw-input ordinals: device enumeration, device information, the registered
//! usage list and the per-message raw record.

use ipc::win32_window::rawinput::*;

pub(crate) const GET_RAW_INPUT_BUFFER: u64 = 0x143d;
pub(crate) const GET_RAW_INPUT_DATA: u64 = 0x143e;
pub(crate) const GET_RAW_INPUT_DEVICE_INFO: u64 = 0x143f;
pub(crate) const GET_RAW_INPUT_DEVICE_LIST: u64 = 0x1440;
pub(crate) const GET_REGISTERED_RAW_INPUT_DEVICES: u64 = 0x1442;
pub(crate) const REGISTER_RAW_INPUT_DEVICES: u64 = 0x14fa;

/// Every raw-input query answers this when it refuses.
pub(crate) const REFUSED: u64 = u32::MAX as u64;

/// Encode one `RAWINPUTDEVICELIST`. # C: O(1)
pub(crate) fn encode_device(device: RawDevice) -> [u8; RAWINPUTDEVICELIST_BYTES] {
    let mut bytes = [0u8; RAWINPUTDEVICELIST_BYTES];
    bytes[0..8].copy_from_slice(&device.handle.to_le_bytes());
    bytes[8..12].copy_from_slice(&device.kind.to_le_bytes());
    bytes
}

/// Encode one `RAWINPUTDEVICE`. # C: O(1)
pub(crate) fn encode_registration(entry: RawRegistration) -> [u8; RAWINPUTDEVICE_BYTES] {
    let mut bytes = [0u8; RAWINPUTDEVICE_BYTES];
    bytes[0..2].copy_from_slice(&entry.usage_page.to_le_bytes());
    bytes[2..4].copy_from_slice(&entry.usage.to_le_bytes());
    bytes[4..8].copy_from_slice(&entry.flags.to_le_bytes());
    bytes[8..16].copy_from_slice(&entry.target.map_or(0u64, |id| id.raw() as u64).to_le_bytes());
    bytes
}

/// Decode one `RAWINPUTDEVICE`. # C: O(1)
pub(crate) fn decode_registration(bytes: &[u8; RAWINPUTDEVICE_BYTES]) -> RawRegistration {
    let target = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    RawRegistration {
        usage_page: u16::from_le_bytes(bytes[0..2].try_into().unwrap()),
        usage: u16::from_le_bytes(bytes[2..4].try_into().unwrap()),
        flags: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        target: u32::try_from(target).ok().and_then(ipc::win32_window::WindowId::from_raw),
    }
}

/// Devices a batch may register at once, bounding the record read from user
/// space.
pub(crate) const MAX_BATCH: usize = 64;

/// How many entries a listing writes and whether the caller's buffer was big
/// enough. A null buffer only reports the count. # C: O(1)
pub(crate) fn listing_plan(buffer: u64, capacity: u32, available: usize) -> (usize, bool) {
    if buffer == 0 { return (0, true); }
    (available.min(capacity as usize), capacity as usize >= available)
}

/// A device-information query answers the units or bytes the command needs,
/// which is the name length for a name request and the record size for an
/// information request. # C: O(1)
pub(crate) fn device_info_length(command: u32, handle: u64) -> Option<u32> {
    match command {
        // The reported name length counts the terminator.
        RIDI_DEVICENAME => device_path(handle).map(|path| path.len() as u32 + 1),
        RIDI_DEVICEINFO => device_info(handle).map(|_| RID_DEVICE_INFO_BYTES as u32),
        // No collection describes a mouse or keyboard, so the preparsed data
        // is empty rather than absent.
        RIDI_PREPARSEDDATA => device_info(handle).map(|_| 0),
        _ => None,
    }
}

/// `GetLastError` values the raw-data reads report.
pub(crate) const ERROR_INVALID_HANDLE: u32 = 6;
pub(crate) const ERROR_INVALID_PARAMETER: u32 = 87;
pub(crate) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// What the raw-data query does with the record it names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RawDataAnswer {
    /// No buffer: store the size the command needs and answer zero.
    Size(u32),
    /// Write these leading bytes of the encoded record and answer their count.
    Data { bytes: [u8; RAWINPUT_BYTES], len: usize },
    /// Refuse with this error.
    Refuse(u32),
}

/// The raw-data query's decision, in the reference's order: an unknown
/// handle, then a wrong header size, then an unknown command; a header
/// request reports the whole record's size in the header it writes.
/// `capacity` is `*pcbSize`, read only when there is a buffer. # C: O(1)
pub(crate) fn raw_data_answer(record: Option<RawRecord>, command: u32, header_size: u64, capacity: Option<u32>) -> RawDataAnswer {
    let Some(record) = record else { return RawDataAnswer::Refuse(ERROR_INVALID_HANDLE); };
    if header_size != RAWINPUTHEADER_BYTES as u64 { return RawDataAnswer::Refuse(ERROR_INVALID_PARAMETER); }
    let header_only = match command { RID_HEADER => true, RID_INPUT => false, _ => return RawDataAnswer::Refuse(ERROR_INVALID_PARAMETER) };
    let len = raw_data_size(&record, header_only);
    let Some(capacity) = capacity else { return RawDataAnswer::Size(len as u32); };
    if (capacity as usize) < len { return RawDataAnswer::Refuse(ERROR_INSUFFICIENT_BUFFER); }
    RawDataAnswer::Data { bytes: record.encode(), len }
}

#[cfg(target_os = "oxide-kernel")]
#[path = "rawinput_raw/kernel.rs"]
pub(super) mod kernel;

#[cfg(test)]
#[path = "rawinput_raw/tests.rs"]
mod tests;
