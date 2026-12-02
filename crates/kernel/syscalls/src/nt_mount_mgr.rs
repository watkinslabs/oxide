//! Mount point manager (`\Device\MountPointManager`) answered from the DOS
//! drive registry (`nt_dos_drive::drive_roots`); no volume table is kept.
//!
//! | drive | volume device | links (QUERY_POINTS order) | unique id |
//! |---|---|---|---|
//! | `A:`,`B:` | `\Device\Floppy<n>` from 0 | `\??\Volume{guid}`, `\DosDevices\X:` | root path + NUL, ≥4 bytes |
//! | `C:`..`Z:` | `\Device\HarddiskVolume<n>` from 1 | same | same |
//!
//! Devices number in drive-letter order per kind; the default GUID is zero
//! but its last byte, the uppercase drive letter. Each drive is its own
//! volume, even when two drives share a root directory. `drive_info` is the
//! one answer for a drive's type, filesystem, serial and label.

extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use crate::nt_dos_drive::DriveRoot;

/// Prefix of a drive-letter mount point's link name.
pub const DOS_DEVICES_LINK_PREFIX: &str = "\\DosDevices\\";
/// Prefix of a volume-GUID mount point's link name.
pub const NT_LINK_PREFIX: &str = "\\??\\";
/// Label file read from a volume's root.
pub const LABEL_FILE: &str = ".windows-label";
/// Serial file (hex text) read from a volume's root.
pub const SERIAL_FILE: &str = ".windows-serial";
/// Bytes read from the label file.
pub const LABEL_FILE_BYTES: usize = 255;
/// Bytes read from the serial file.
pub const SERIAL_FILE_BYTES: usize = 31;
const LABEL_UNITS: usize = 255;
const MIN_UNIQUE_ID: usize = 4;

const MOUNTMGR_CONTROL_TYPE: u32 = b'm' as u32;
const METHOD_BUFFERED: u32 = 0;
const FILE_ANY_ACCESS: u32 = 0;
const FILE_READ_ACCESS: u32 = 1;
const fn ctl_code(function: u32, access: u32) -> u32 {
    MOUNTMGR_CONTROL_TYPE << 16 | access << 14 | function << 2 | METHOD_BUFFERED
}
pub const IOCTL_MOUNTMGR_QUERY_POINTS: u32 = ctl_code(2, FILE_ANY_ACCESS);
pub const IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH: u32 = ctl_code(12, FILE_ANY_ACCESS);
pub const IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS: u32 = ctl_code(13, FILE_ANY_ACCESS);
pub const IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE: u32 = ctl_code(33, FILE_READ_ACCESS);

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
pub const STATUS_NO_SUCH_DEVICE: u32 = 0xc000_000e;
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
pub const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;

// GetDriveType values carried by QUERY_UNIX_DRIVE.
pub const DRIVE_REMOVABLE: u32 = 2;
pub const DRIVE_FIXED: u32 = 3;
// `mountmgr_fs_type` values; a volume whose filesystem is not probed is NTFS.
pub const MOUNTMGR_FS_TYPE_NTFS: u32 = 0;
pub const MOUNTMGR_FS_TYPE_FAT: u32 = 1;
pub const MOUNTMGR_FS_TYPE_FAT32: u32 = 2;
pub const MOUNTMGR_FS_TYPE_ISO9660: u32 = 3;
pub const MOUNTMGR_FS_TYPE_UDF: u32 = 4;

/// Device class of one drive's volume.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VolumeKind { Floppy, HarddiskVolume }

/// One drive's volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume { pub index: u8, pub kind: VolumeKind, pub device: String, pub guid_link: String, pub mount: String }

impl Volume {
    /// Mount-point unique id: the root path, NUL-terminated, zero-padded. # C: O(path)
    pub fn unique_id(&self) -> Vec<u8> {
        let mut id = self.mount.as_bytes().to_vec();
        id.push(0);
        if id.len() < MIN_UNIQUE_ID { id.resize(MIN_UNIQUE_ID, 0); }
        id
    }
    /// Serial when the root carries no serial file: GUID bytes 12..16. # C: O(1)
    pub fn default_serial(&self) -> u32 { u32::from_le_bytes([0, 0, 0, b'A' + self.index]) }
    /// `GetDriveType` value of the volume. # C: O(1)
    pub fn drive_type(&self) -> u32 { if self.kind == VolumeKind::Floppy { DRIVE_REMOVABLE } else { DRIVE_FIXED } }
}

/// Volumes of `roots` (sorted by letter). # C: O(drives)
pub fn volumes(roots: &[DriveRoot]) -> Vec<Volume> {
    let (mut floppy, mut disk) = (0u32, 1u32);
    roots.iter().map(|root| {
        let kind = if root.index < 2 { VolumeKind::Floppy } else { VolumeKind::HarddiskVolume };
        let device = if kind == VolumeKind::Floppy { floppy += 1; format!("\\Device\\Floppy{}", floppy - 1) }
            else { disk += 1; format!("\\Device\\HarddiskVolume{}", disk - 1) };
        let guid_link = format!("{}Volume{{00000000-0000-0000-0000-0000000000{:02x}}}", NT_LINK_PREFIX, b'A' + root.index);
        Volume { index: root.index, kind, device, guid_link, mount: root.path.clone() }
    }).collect()
}

/// Volume of drive `index`, `None` when no drive root holds that letter. # C: O(drives)
pub fn drive_volume(index: u8, roots: &[DriveRoot]) -> Option<Volume> {
    volumes(roots).into_iter().find(|volume| volume.index == index)
}

/// What the mount manager reports for one drive. The one owner of a
/// drive's serial and label: QUERY_UNIX_DRIVE and the volume information of
/// every file on the drive both answer from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveInfo { pub drive_type: u32, pub fs_type: u32, pub serial: u32, pub label: Vec<u16> }

/// Drive record of `volume`: label and serial from the files at its root
/// (`read_root_file(root, name, cap)`), a zero or absent serial replaced by
/// the default GUID's serial. # C: O(file bytes)
pub fn drive_info<F>(volume: &Volume, mut read_root_file: F) -> DriveInfo
where F: FnMut(&str, &str, usize) -> Option<Vec<u8>> {
    let label = read_root_file(&volume.mount, LABEL_FILE, LABEL_FILE_BYTES).map(|bytes| parse_label(&bytes)).unwrap_or_default();
    let serial = read_root_file(&volume.mount, SERIAL_FILE, SERIAL_FILE_BYTES).map(|bytes| parse_serial(&bytes)).unwrap_or(0);
    let serial = if serial == 0 { volume.default_serial() } else { serial };
    DriveInfo { drive_type: volume.drive_type(), fs_type: MOUNTMGR_FS_TYPE_NTFS, serial, label }
}

/// One registered mount point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountPoint { pub link: String, pub device: String, pub id: Vec<u8> }

/// Mount points of `roots`: per volume its GUID link, then its drive link. # C: O(drives)
pub fn mount_points(roots: &[DriveRoot]) -> Vec<MountPoint> {
    let mut points = Vec::new();
    for volume in volumes(roots) {
        let id = volume.unique_id();
        let mut drive = String::from(DOS_DEVICES_LINK_PREFIX);
        drive.push_str(&crate::nt_dos_drive::drive_link_name(volume.index));
        points.push(MountPoint { link: volume.guid_link.clone(), device: volume.device.clone(), id: id.clone() });
        points.push(MountPoint { link: drive, device: volume.device, id });
    }
    points
}

/// Completed control request: status and the `Information` bytes returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply { pub status: u32, pub output: Vec<u8> }

/// Answer one mount-manager control request. `input` is the caller's input
/// buffer, `out_len` its output capacity; `read_root_file(root, name, cap)`
/// reads at most `cap` bytes of a file at a volume root. Buffered transfer:
/// the reply is built over the input bytes, as the system buffer is.
/// # C: O(drives + input)
pub fn ioctl<F>(code: u32, input: &[u8], out_len: usize, roots: &[DriveRoot], read_root_file: F) -> Reply
where F: FnMut(&str, &str, usize) -> Option<Vec<u8>> {
    let mut buffer = input.to_vec();
    if buffer.len() < out_len { buffer.resize(out_len, 0); }
    let (status, information) = match code {
        IOCTL_MOUNTMGR_QUERY_POINTS => query_points(&mut buffer, input.len(), out_len, roots),
        IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE => query_unix_drive(&mut buffer, input.len(), out_len, roots, read_root_file),
        IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH | IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS =>
            query_dos_volume_path(&mut buffer, input.len(), out_len, roots),
        _ => (STATUS_NOT_SUPPORTED, 0),
    };
    buffer.truncate(information.min(out_len));
    Reply { status, output: buffer }
}

fn u16_at(bytes: &[u8], at: usize) -> u16 { u16::from_le_bytes([bytes[at], bytes[at + 1]]) }
fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) }
fn put_u16(bytes: &mut [u8], at: usize, value: u16) { bytes[at..at + 2].copy_from_slice(&value.to_le_bytes()); }
fn put_u32(bytes: &mut [u8], at: usize, value: u32) { bytes[at..at + 4].copy_from_slice(&value.to_le_bytes()); }
fn utf16(text: &str) -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() }

/// UTF-16 units equal without ASCII case. # C: O(len)
fn equal_units(left: &[u8], right: &[u8]) -> bool {
    let fold = |unit: u16| if (b'a' as u16..=b'z' as u16).contains(&unit) { unit - 0x20 } else { unit };
    left.len() == right.len() && left.chunks_exact(2).zip(right.chunks_exact(2))
        .all(|(a, b)| fold(u16::from_le_bytes([a[0], a[1]])) == fold(u16::from_le_bytes([b[0], b[1]])))
}

// MOUNTMGR_MOUNT_POINT: three (ULONG offset, USHORT length) pairs, 8 bytes apart.
const POINT_BYTES: usize = 24;
const POINT_LINK: usize = 0;
const POINT_ID: usize = 8;
const POINT_DEVICE: usize = 16;
// MOUNTMGR_MOUNT_POINTS: ULONG Size, ULONG NumberOfMountPoints, points.
const POINTS_HEADER: usize = 8;
const POINTS_MIN: usize = POINTS_HEADER + POINT_BYTES;

/// One filter field of the request record: `None` when its offset is zero.
fn field(input: &[u8], at: usize) -> Option<&[u8]> {
    let offset = u32_at(input, at) as usize;
    (offset != 0).then(|| &input[offset..offset + u16_at(input, at + 4) as usize])
}

/// QUERY_POINTS: mount points matching every filter the request names. # C: O(points)
fn query_points(buffer: &mut [u8], in_len: usize, out_len: usize, roots: &[DriveRoot]) -> (u32, usize) {
    if in_len < POINT_BYTES || out_len < POINTS_MIN { return (STATUS_INVALID_PARAMETER, 0); }
    for at in [POINT_LINK, POINT_ID, POINT_DEVICE] {
        let (offset, length) = (u32_at(buffer, at), u32::from(u16_at(buffer, at + 4)));
        let Some(end) = offset.checked_add(length) else { return (STATUS_INVALID_PARAMETER, 0); };
        if end as usize > in_len { return (STATUS_INVALID_PARAMETER, 0); }
    }
    let input = buffer[..in_len].to_vec();
    let matches: Vec<MountPoint> = mount_points(roots).into_iter().filter(|point| {
        field(&input, POINT_LINK).is_none_or(|name| equal_units(name, &utf16(&point.link)))
            && field(&input, POINT_DEVICE).is_none_or(|name| equal_units(name, &utf16(&point.device)))
            && field(&input, POINT_ID).is_none_or(|id| id == point.id.as_slice())
    }).collect();
    let mut pos = POINTS_HEADER + POINT_BYTES * matches.len();
    let size = matches.iter().fold(pos, |size, point| {
        (size + utf16(&point.device).len() + utf16(&point.link).len() + point.id.len() + 1) & !1
    });
    if size > out_len {
        put_u32(buffer, 0, size as u32);
        return (STATUS_BUFFER_OVERFLOW, 4);
    }
    put_u32(buffer, 4, matches.len() as u32);
    for (index, point) in matches.iter().enumerate() {
        let record = POINTS_HEADER + POINT_BYTES * index;
        for (at, bytes) in [(POINT_DEVICE, utf16(&point.device)), (POINT_LINK, utf16(&point.link)), (POINT_ID, point.id.clone())] {
            put_u32(buffer, record + at, pos as u32);
            put_u16(buffer, record + at + 4, bytes.len() as u16);
            buffer[record + at + 6..record + at + 8].fill(0);
            buffer[pos..pos + bytes.len()].copy_from_slice(&bytes);
            pos += bytes.len();
        }
        pos = (pos + 1) & !1;
    }
    put_u32(buffer, 0, pos as u32);
    (STATUS_SUCCESS, pos)
}

// struct mountmgr_unix_drive.
const UNIX_DRIVE_BYTES: usize = 32;
const UD_SIZE: usize = 0;
const UD_TYPE: usize = 4;
const UD_FS_TYPE: usize = 8;
const UD_SERIAL: usize = 12;
const UD_LETTER: usize = 24;
const UD_MOUNT_POINT: usize = 26;
const UD_DEVICE: usize = 28;
const UD_LABEL: usize = 30;

/// Label text of a label file: trailing blanks and line ends dropped,
/// at most 255 UTF-16 units. # C: O(bytes)
pub fn parse_label(bytes: &[u8]) -> Vec<u16> {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\r' | b'\n') { end -= 1; }
    let mut units: Vec<u16> = String::from_utf8_lossy(&bytes[..end]).encode_utf16().collect();
    units.truncate(LABEL_UNITS);
    units
}

/// Serial of a serial file: leading space, optional sign and `0x`, then hex
/// digits up to the first other byte; saturates, kept to 32 bits. # C: O(bytes)
pub fn parse_serial(bytes: &[u8]) -> u32 {
    let mut at = 0;
    while at < bytes.len() && matches!(bytes[at], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') { at += 1; }
    let negative = bytes.get(at) == Some(&b'-');
    if matches!(bytes.get(at), Some(b'-' | b'+')) { at += 1; }
    if bytes.get(at) == Some(&b'0') && matches!(bytes.get(at + 1), Some(b'x' | b'X'))
        && bytes.get(at + 2).is_some_and(u8::is_ascii_hexdigit) { at += 2; }
    let mut value = 0u64;
    let mut saturated = false;
    while let Some(digit) = bytes.get(at).and_then(|byte| (*byte as char).to_digit(16)) {
        match value.checked_mul(16).and_then(|value| value.checked_add(u64::from(digit))) {
            Some(next) => value = next,
            None => saturated = true,
        }
        at += 1;
    }
    if saturated { return u32::MAX; }
    (if negative { value.wrapping_neg() } else { value }) as u32
}

/// One UTF-16 unit lowered when its lowercase is one BMP unit. # C: O(1)
fn lower_unit(unit: u16) -> u16 {
    let Some(ch) = char::from_u32(u32::from(unit)) else { return unit; };
    let mut lower = ch.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(first), None) if (first as u32) <= u32::from(u16::MAX) => first as u32 as u16,
        _ => unit,
    }
}

/// QUERY_UNIX_DRIVE: one drive's type, filesystem, serial, label and root.
/// A zero letter asks by Unix device; no volume has a Unix device. # C: O(drives)
fn query_unix_drive<F>(buffer: &mut [u8], in_len: usize, out_len: usize, roots: &[DriveRoot], read_root_file: F) -> (u32, usize)
where F: FnMut(&str, &str, usize) -> Option<Vec<u8>> {
    if in_len < UNIX_DRIVE_BYTES { return (STATUS_INVALID_PARAMETER, 0); }
    let letter = lower_unit(u16_at(buffer, UD_LETTER));
    if letter != 0 && !(b'a' as u16..=b'z' as u16).contains(&letter) { return (STATUS_INVALID_PARAMETER, 0); }
    let volume = (letter != 0).then(|| drive_volume((letter - b'a' as u16) as u8, roots)).flatten();
    let Some(volume) = volume else { return (STATUS_NO_SUCH_DEVICE, 0); };
    let DriveInfo { drive_type, fs_type, serial, label } = drive_info(&volume, read_root_file);
    let label_bytes = (label.len() + 1) * 2;
    let mount_bytes = volume.mount.len() + 1;
    let size = UNIX_DRIVE_BYTES + label_bytes + mount_bytes;
    put_u32(buffer, UD_SIZE, size as u32);
    put_u16(buffer, UD_LETTER, letter);
    put_u32(buffer, UD_TYPE, drive_type);
    put_u32(buffer, UD_FS_TYPE, fs_type);
    put_u32(buffer, UD_SERIAL, serial);
    for at in [UD_MOUNT_POINT, UD_DEVICE, UD_LABEL] { put_u16(buffer, at, 0); }
    let mut ptr = UNIX_DRIVE_BYTES;
    if ptr + label_bytes <= out_len {
        put_u16(buffer, UD_LABEL, ptr as u16);
        for unit in label.iter().chain([0u16].iter()) { put_u16(buffer, ptr, *unit); ptr += 2; }
    }
    if ptr + mount_bytes <= out_len {
        put_u16(buffer, UD_MOUNT_POINT, ptr as u16);
        buffer[ptr..ptr + mount_bytes - 1].copy_from_slice(volume.mount.as_bytes());
        buffer[ptr + mount_bytes - 1] = 0;
        ptr += mount_bytes;
    }
    let status = if size > out_len { STATUS_BUFFER_OVERFLOW } else { STATUS_SUCCESS };
    (status, ptr)
}

// MOUNTMGR_TARGET_NAME: USHORT DeviceNameLength, WCHAR DeviceName[].
const TARGET_NAME_MIN: usize = 4;
const TARGET_NAME: usize = 2;
// MOUNTMGR_VOLUME_PATHS: ULONG MultiSzLength, WCHAR MultiSz[].
const VOLUME_PATHS_HEADER: usize = 4;

/// The volume a target name reaches: its device name or any of its links
/// (`\??\X:` and `\DosDevices\X:` alike). # C: O(drives)
fn target_volume(name: &[u8], roots: &[DriveRoot]) -> Option<Volume> {
    volumes(roots).into_iter().find(|volume| {
        let drive = crate::nt_dos_drive::drive_link_name(volume.index);
        [volume.device.clone(), volume.guid_link.clone(), format!("{NT_LINK_PREFIX}{drive}"), format!("{DOS_DEVICES_LINK_PREFIX}{drive}")]
            .iter().any(|candidate| equal_units(name, &utf16(candidate)))
    })
}

/// QUERY_DOS_VOLUME_PATH(S): the drive letter of the volume a target
/// names, as a double-NUL-terminated list (`X:`). Every volume is a drive
/// and no folder mount points exist, so both forms answer the same list.
/// # C: O(drives)
fn query_dos_volume_path(buffer: &mut [u8], in_len: usize, out_len: usize, roots: &[DriveRoot]) -> (u32, usize) {
    if in_len < TARGET_NAME_MIN { return (STATUS_INVALID_PARAMETER, 0); }
    let length = u16_at(buffer, 0) as usize;
    if length & 1 != 0 || TARGET_NAME + length > in_len || out_len < VOLUME_PATHS_HEADER { return (STATUS_INVALID_PARAMETER, 0); }
    let Some(volume) = target_volume(&buffer[TARGET_NAME..TARGET_NAME + length], roots) else {
        return (STATUS_OBJECT_NAME_NOT_FOUND, 0);
    };
    let mut multi = utf16(&crate::nt_dos_drive::drive_link_name(volume.index));
    multi.extend_from_slice(&[0; 4]);
    put_u32(buffer, 0, multi.len() as u32);
    let total = VOLUME_PATHS_HEADER + multi.len();
    if total > out_len { return (STATUS_BUFFER_OVERFLOW, VOLUME_PATHS_HEADER); }
    buffer[VOLUME_PATHS_HEADER..total].copy_from_slice(&multi);
    (STATUS_SUCCESS, total)
}
