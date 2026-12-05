//! Display configuration (`GetDisplayConfigBufferSizes`, `QueryDisplayConfig`,
//! `DisplayConfigGetDeviceInfo`): the one source and monitor `devices` names,
//! driven by the display adapter whose LUID the D3DKMT adapter queries report,
//! in the current mode. Records are composed here; the live entry copies them.
use super::devices::{MONITOR_INTERFACE, SOURCE_NAME};
use super::devmode::{put_wide, DisplayMode};
use alloc::vec;
use alloc::vec::Vec;

/// `QDC_*` request flags; the first three select which paths a query returns.
pub(crate) const QDC_ALL_PATHS: u32 = 0x0000_0001;
pub(crate) const QDC_ONLY_ACTIVE_PATHS: u32 = 0x0000_0002;
pub(crate) const QDC_DATABASE_CURRENT: u32 = 0x0000_0004;
pub(crate) const QDC_VIRTUAL_MODE_AWARE: u32 = 0x0000_0010;
const QDC_RETRIEVE_MASK: u32 = QDC_ALL_PATHS | QDC_ONLY_ACTIVE_PATHS | QDC_DATABASE_CURRENT;

pub(crate) use super::raw::{ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_SUCCESS};
pub(crate) const STATUS_SUCCESS: u32 = 0;
pub(crate) const STATUS_UNSUCCESSFUL: u32 = 0xc000_0001;
pub(crate) const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;

/// Record sizes.
pub(crate) const PATH_BYTES: usize = 72;
pub(crate) const MODE_BYTES: usize = 64;
pub(crate) const HEADER_BYTES: usize = 20;

/// `DISPLAYCONFIG_DEVICE_INFO_TYPE` values and each packet's size.
pub(crate) const GET_SOURCE_NAME: i32 = 1;
pub(crate) const GET_TARGET_NAME: i32 = 2;
pub(crate) const GET_TARGET_PREFERRED_MODE: i32 = 3;
pub(crate) const GET_ADAPTER_NAME: i32 = 4;
pub(crate) const GET_ADVANCED_COLOR_INFO: i32 = 9;
pub(crate) const SOURCE_NAME_BYTES: usize = 84;
pub(crate) const TARGET_NAME_BYTES: usize = 420;
pub(crate) const PREFERRED_MODE_BYTES: usize = 80;
pub(crate) const ADAPTER_NAME_BYTES: usize = 276;
pub(crate) const ADVANCED_COLOR_BYTES: usize = 32;
/// Largest packet any answered type fills.
pub(crate) const MAX_PACKET_BYTES: usize = TARGET_NAME_BYTES;

const MODE_TYPE_SOURCE: u32 = 1;
const MODE_TYPE_TARGET: u32 = 2;
const MODE_TYPE_DESKTOP_IMAGE: u32 = 3;
const PATH_ACTIVE: u32 = 0x0000_0001;
const PATH_SUPPORT_VIRTUAL_MODE: u32 = 0x0000_0008;
const SOURCE_IN_USE: u32 = 0x0000_0001;
const TARGET_IN_USE: u32 = 0x0000_0001;
const CLONE_GROUP_INVALID: u32 = 0xffff;
const OUTPUT_DISPLAYPORT_EXTERNAL: u32 = 10;
const OUTPUT_INTERNAL: u32 = 0x8000_0000;
const ROTATION_IDENTITY: u32 = 1;
const SCALING_IDENTITY: u32 = 1;
/// The current mode carries display flags without interlacing: progressive.
const SCANLINE_PROGRESSIVE: u32 = 1;
const VIDEO_STANDARD_OTHER: u32 = 255;
const TOPOLOGY_INTERNAL: u32 = 1;
const COLOR_ENCODING_RGB: u32 = 0;
const SDR_BITS_PER_CHANNEL: u32 = 8;
/// The source and target the one path joins.
const SOURCE_ID: u32 = 0;
const TARGET_ID: u32 = 0;
/// Adapter device path: the display adapter's PCI instance (no identity
/// published: zero ids, instance 0) and the display adapter interface class.
const ADAPTER_PATH: &str = "\\\\?\\PCI#VEN_0000&DEV_0000&SUBSYS_00000000&REV_00#00000000#{5B45201D-F2F2-4F3B-85BB-30FF1F953599}";
const TARGET_FRIENDLY_NAME: &str = "Display1";
const NAME_CHARS: usize = 32;
const FRIENDLY_CHARS: usize = 64;
const PATH_CHARS: usize = 128;

/// The active display: its current mode and its adapter's LUID.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Active { pub mode: DisplayMode, pub luid: u64 }

fn put32(bytes: &mut [u8], offset: usize, value: u32) { bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes()); }
fn get32(bytes: &[u8], offset: usize) -> u32 { u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) }
fn put_luid(bytes: &mut [u8], offset: usize, luid: u64) { bytes[offset..offset + 8].copy_from_slice(&luid.to_le_bytes()); }
fn wide(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

/// Path and mode counts. `Err` is the error code; the path count is reset
/// to zero before the flags are checked. # C: O(1)
pub(crate) fn buffer_sizes(flags: u32, active: bool) -> Result<(u32, u32), u32> {
    let retrieve = flags & QDC_RETRIEVE_MASK;
    if !matches!(retrieve, QDC_ALL_PATHS | QDC_ONLY_ACTIVE_PATHS | QDC_DATABASE_CURRENT) { return Err(ERROR_INVALID_PARAMETER); }
    if flags & !(QDC_RETRIEVE_MASK | QDC_VIRTUAL_MODE_AWARE) != 0 { return Err(ERROR_INVALID_PARAMETER); }
    let paths = u32::from(active);
    let per_path = if flags & QDC_VIRTUAL_MODE_AWARE != 0 { 3 } else { 2 };
    Ok((paths, paths * per_path))
}

/// What a query answers: the error code, the topology to store (written
/// before the paths are composed) and, on success, the records.
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct Query { pub status: u32, pub topology: Option<u32>, pub paths: Vec<u8>, pub modes: Vec<u8> }

/// Compose the active paths for caller capacities `paths`/`modes`;
/// `topology` says whether the caller passed a topology pointer. # C: O(1)
pub(crate) fn query(flags: u32, paths: u32, modes: u32, topology: bool, active: Option<Active>) -> Query {
    let fail = |status| Query { status, ..Query::default() };
    if paths == 0 || modes == 0 { return fail(ERROR_INVALID_PARAMETER); }
    let retrieve = flags & QDC_RETRIEVE_MASK;
    if !matches!(retrieve, QDC_ALL_PATHS | QDC_ONLY_ACTIVE_PATHS | QDC_DATABASE_CURRENT) { return fail(ERROR_INVALID_PARAMETER); }
    if (retrieve == QDC_DATABASE_CURRENT) != topology { return fail(ERROR_INVALID_PARAMETER); }
    if flags & !(QDC_RETRIEVE_MASK | QDC_VIRTUAL_MODE_AWARE) != 0 { return fail(ERROR_INVALID_PARAMETER); }
    let topology = topology.then_some(TOPOLOGY_INTERNAL);
    let Some(active) = active else { return Query { status: ERROR_SUCCESS, topology, ..Query::default() }; };
    let virtual_aware = flags & QDC_VIRTUAL_MODE_AWARE != 0;
    // Source mode, target mode, then the desktop image when virtual-mode aware.
    let needed = if virtual_aware { 3 } else { 2 };
    if modes < needed { return Query { status: ERROR_INSUFFICIENT_BUFFER, topology, ..Query::default() }; }
    let mode = active.mode;
    let mut mode_records = vec![0u8; MODE_BYTES * needed as usize];
    source_mode(&mut mode_records[..MODE_BYTES], active);
    target_mode(&mut mode_records[MODE_BYTES..2 * MODE_BYTES], active, flags);
    if virtual_aware { desktop_mode(&mut mode_records[2 * MODE_BYTES..], active); }
    let mut path = vec![0u8; PATH_BYTES];
    put_luid(&mut path, 0, active.luid);
    put32(&mut path, 8, SOURCE_ID);
    put32(&mut path, 12, if virtual_aware { CLONE_GROUP_INVALID } else { 0 });
    put32(&mut path, 16, SOURCE_IN_USE);
    put_luid(&mut path, 20, active.luid);
    put32(&mut path, 28, TARGET_ID);
    put32(&mut path, 32, if virtual_aware { 2 | (1 << 16) } else { 1 });
    put32(&mut path, 36, OUTPUT_DISPLAYPORT_EXTERNAL);
    put32(&mut path, 40, ROTATION_IDENTITY);
    put32(&mut path, 44, SCALING_IDENTITY);
    put32(&mut path, 48, mode.frequency);
    put32(&mut path, 52, 1);
    put32(&mut path, 56, SCANLINE_PROGRESSIVE);
    put32(&mut path, 60, 1);
    put32(&mut path, 64, TARGET_IN_USE);
    put32(&mut path, 68, PATH_ACTIVE | if virtual_aware { PATH_SUPPORT_VIRTUAL_MODE } else { 0 });
    Query { status: ERROR_SUCCESS, topology, paths: path, modes: mode_records }
}

fn mode_header(record: &mut [u8], kind: u32, id: u32, luid: u64) {
    put32(record, 0, kind);
    put32(record, 4, id);
    put_luid(record, 8, luid);
}

fn source_mode(record: &mut [u8], active: Active) {
    mode_header(record, MODE_TYPE_SOURCE, SOURCE_ID, active.luid);
    put32(record, 16, active.mode.width);
    put32(record, 20, active.mode.height);
    put32(record, 24, pixel_format(active.mode.bits));
}

/// `DISPLAYCONFIG_PIXELFORMAT`: bytes per pixel for a GDI depth, else non-GDI.
fn pixel_format(bits: u32) -> u32 { if matches!(bits, 8 | 16 | 24 | 32) { bits / 8 } else { 5 } }

/// `DISPLAYCONFIG_VIDEO_SIGNAL_INFO` at `at`; the products wrap in 32 bits
/// as the mode fields do. `total` is false for the stored-database query.
fn signal_info(record: &mut [u8], at: usize, mode: DisplayMode, total: bool) {
    let rate = mode.frequency.wrapping_mul(mode.width).wrapping_mul(mode.height);
    record[at..at + 8].copy_from_slice(&u64::from(rate).to_le_bytes());
    put32(record, at + 8, mode.frequency.wrapping_mul(mode.width));
    put32(record, at + 12, 1);
    put32(record, at + 16, mode.frequency);
    put32(record, at + 20, 1);
    put32(record, at + 24, mode.width);
    put32(record, at + 28, mode.height);
    put32(record, at + 32, if total { mode.width } else { 0 });
    put32(record, at + 36, if total { mode.height } else { 0 });
    put32(record, at + 40, VIDEO_STANDARD_OTHER);
    put32(record, at + 44, SCANLINE_PROGRESSIVE);
}

fn target_mode(record: &mut [u8], active: Active, flags: u32) {
    mode_header(record, MODE_TYPE_TARGET, TARGET_ID, active.luid);
    signal_info(record, 16, active.mode, flags & QDC_DATABASE_CURRENT == 0);
}

fn desktop_mode(record: &mut [u8], active: Active) {
    mode_header(record, MODE_TYPE_DESKTOP_IMAGE, TARGET_ID, active.luid);
    let (width, height) = (active.mode.width, active.mode.height);
    for (index, value) in [width, height, 0, 0, width, height, 0, 0, width, height].into_iter().enumerate() { put32(record, 16 + index * 4, value); }
}

/// Answer one `DisplayConfigGetDeviceInfo` packet in place. Returns the
/// NTSTATUS and how many leading bytes of `packet` the caller gets back.
/// `packet` holds at least the header and at most `MAX_PACKET_BYTES`;
/// `size` is the header's own size field. # C: O(1)
pub(crate) fn device_info(packet: &mut [u8], size: u32, active: Option<Active>) -> (u32, usize) {
    if (size as usize) < HEADER_BYTES || packet.len() < HEADER_BYTES { return (STATUS_UNSUCCESSFUL, 0); }
    let kind = get32(packet, 0) as i32;
    let luid = u64::from_le_bytes(packet[8..16].try_into().unwrap());
    let id = get32(packet, 16);
    let size = size as usize;
    let needed = match kind {
        GET_SOURCE_NAME => SOURCE_NAME_BYTES,
        GET_TARGET_NAME => TARGET_NAME_BYTES,
        GET_TARGET_PREFERRED_MODE => PREFERRED_MODE_BYTES,
        GET_ADAPTER_NAME => ADAPTER_NAME_BYTES,
        GET_ADVANCED_COLOR_INFO => ADVANCED_COLOR_BYTES,
        _ => return (STATUS_INVALID_PARAMETER, 0),
    };
    if size < needed || packet.len() < needed { return (STATUS_INVALID_PARAMETER, 0); }
    let ours = active.filter(|active| active.luid == luid);
    let target = ours.filter(|_| id == TARGET_ID);
    let record = &mut packet[..needed];
    match kind {
        GET_SOURCE_NAME => {
            if ours.is_none() || id != SOURCE_ID { return (STATUS_UNSUCCESSFUL, 0); }
            put_wide(record, HEADER_BYTES, NAME_CHARS, &wide(SOURCE_NAME));
        }
        GET_TARGET_NAME => {
            // Everything after the header is cleared before the target is looked up.
            record[HEADER_BYTES..].fill(0);
            if target.is_none() { return (STATUS_UNSUCCESSFUL, needed); }
            put32(record, 24, OUTPUT_INTERNAL);
            put_wide(record, 36, FRIENDLY_CHARS, &wide(TARGET_FRIENDLY_NAME));
            put_wide(record, 36 + FRIENDLY_CHARS * 2, PATH_CHARS, &wide(MONITOR_INTERFACE));
        }
        GET_TARGET_PREFERRED_MODE => {
            record[HEADER_BYTES..].fill(0);
            let Some(active) = target else { return (STATUS_UNSUCCESSFUL, needed); };
            put32(record, 20, active.mode.width);
            put32(record, 24, active.mode.height);
            signal_info(record, 32, active.mode, true);
        }
        GET_ADAPTER_NAME => {
            if ours.is_none() { return (STATUS_UNSUCCESSFUL, 0); }
            put_wide(record, HEADER_BYTES, PATH_CHARS, &wide(ADAPTER_PATH));
        }
        _ => {
            if target.is_none() { return (STATUS_UNSUCCESSFUL, 0); }
            // Standard dynamic range: no advanced colour, RGB, 8 bits per channel.
            put32(record, 20, 0);
            put32(record, 24, COLOR_ENCODING_RGB);
            put32(record, 28, SDR_BITS_PER_CHANNEL);
        }
    }
    (STATUS_SUCCESS, needed)
}

#[cfg(test)]
#[path = "../tests/display_config.rs"]
mod tests;
