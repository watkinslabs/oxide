//! Variable-length process records and the image-header record, read from
//! the target's mapped image, its process parameters and its handle table.

extern crate alloc;

use alloc::vec::Vec;
use sched::Task;

use super::exec_common::report;
use super::process_query::Record;
use super::records::{unicode_header, utf16_bytes};
use super::status::{ACCESS_VIOLATION, INFO_LENGTH_MISMATCH, INVALID_HANDLE, INVALID_PARAMETER, SUCCESS};
use crate::{nt_process_command_line as command_line, nt_process_image_policy as image_policy};

const UNICODE_HEADER_BYTES: u32 = 16;
const TERMINATOR_BYTES: u32 = 2;
/// NT-namespace prefix of a DOS path.
const DOS_DEVICES_PREFIX: &str = "\\??\\";

/// Produce one variable-length process record. # C: O(record)
pub fn variable(record: Record, cur: &Task, target: &Task, info: u64, length: u32, ret_len: u64) -> u64 {
    match record {
        Record::ImageFileName => image_name(target, info, length, ret_len, false),
        Record::ImageFileNameWin32 => image_name(target, info, length, ret_len, true),
        Record::HandleTable => handle_table(target, info, length, ret_len),
        Record::CommandLine => command_line(&Reader::of(cur, target), target, info, length, ret_len),
        _ => INVALID_PARAMETER,
    }
}

/// Image path: the reply buffer follows the string header and its
/// terminator; a name that does not fit is a length error reporting the
/// size it needs. # C: O(path)
fn image_name(target: &Task, info: u64, length: u32, ret_len: u64, win32: bool) -> u64 {
    let Some(raw) = target.exe_path() else { return report(ret_len, Some(0), INVALID_HANDLE) };
    let Some(dos) = crate::nt_path::render_windows_path(&raw) else { return report(ret_len, Some(0), INVALID_HANDLE) };
    let mut path = alloc::string::String::new();
    if !win32 { path.push_str(DOS_DEVICES_PREFIX); }
    path.push_str(&dos);
    let text = utf16_bytes(&path);
    let Ok(bytes) = u16::try_from(text.len()) else { return INVALID_PARAMETER; };
    let minimum = UNICODE_HEADER_BYTES + TERMINATOR_BYTES;
    let required = minimum + bytes as u32;
    if length.saturating_sub(minimum) < bytes as u32 { return report(ret_len, Some(required), INFO_LENGTH_MISMATCH); }
    let mut out = Vec::with_capacity(required as usize);
    out.extend_from_slice(&unicode_header(bytes, bytes + TERMINATOR_BYTES as u16, info + UNICODE_HEADER_BYTES as u64));
    out.extend_from_slice(&text);
    out.extend_from_slice(&[0, 0]);
    if uaccess::copy_to_user(info, &out).is_err() { return ACCESS_VIOLATION; }
    report(ret_len, Some(required), SUCCESS)
}

/// Every live handle value of the target process as a ULONG array.
/// # C: O(handles)
fn handle_table(target: &Task, info: u64, length: u32, ret_len: u64) -> u64 {
    let handles = target.thread_group.nt_handles().live_handles();
    let out: Vec<u8> = handles.iter().flat_map(|handle| handle.raw().to_le_bytes()).collect();
    let required = out.len() as u32;
    if length < required { return report(ret_len, Some(required), INFO_LENGTH_MISMATCH); }
    if !out.is_empty() && uaccess::copy_to_user(info, &out).is_err() { return ACCESS_VIOLATION; }
    report(ret_len, Some(required), SUCCESS)
}

/// The command line the process parameters carry. # C: O(command line)
fn command_line(reader: &Reader, target: &Task, info: u64, length: u32, ret_len: u64) -> u64 {
    const PEB_PROCESS_PARAMETERS_OFF: u64 = 0x20;
    const PARAM_COMMAND_LINE_OFF: u64 = 0x70;
    let peb = target.nt_peb();
    let params = peb.checked_add(PEB_PROCESS_PARAMETERS_OFF).and_then(|at| reader.u64(at)).unwrap_or(0);
    if peb == 0 || params == 0 { return INVALID_PARAMETER; }
    let Some(header) = params.checked_add(PARAM_COMMAND_LINE_OFF) else { return INVALID_PARAMETER; };
    let (Some(packed), Some(buffer)) = (reader.u32(header), header.checked_add(8).and_then(|at| reader.u64(at))) else { return INVALID_PARAMETER; };
    let bytes = match command_line::source_bytes(packed as u16, (packed >> 16) as u16, buffer) { Ok(bytes) => bytes, Err(status) => return status };
    let Some(required) = command_line::required_bytes(bytes) else { return INVALID_PARAMETER; };
    if (length as usize) < required { return report(ret_len, Some(required as u32), INFO_LENGTH_MISMATCH); }
    let Some(header) = command_line::encode_header(bytes, info + command_line::HEADER_BYTES as u64) else { return INVALID_PARAMETER; };
    let mut out = alloc::vec![0u8; required];
    out[..command_line::HEADER_BYTES].copy_from_slice(&header);
    if bytes != 0 && !reader.bytes(buffer, &mut out[command_line::HEADER_BYTES..required - 2]) { return INVALID_PARAMETER; }
    if uaccess::copy_to_user(info, &out).is_err() { return ACCESS_VIOLATION; }
    report(ret_len, Some(required as u32), SUCCESS)
}

/// `SECTION_IMAGE_INFORMATION` of the process's main image, read from the
/// headers the loader mapped. # C: O(sections)
pub fn image_information(cur: &Task, target: &Task) -> Result<[u8; image_policy::BYTES], u64> {
    let reader = Reader::of(cur, target);
    const PE_SIGNATURE: u32 = 0x0000_4550;
    const PE32_PLUS_MAGIC: u16 = 0x020b;
    const MIN_OPTIONAL_HEADER: u16 = 112;
    let bad = INVALID_PARAMETER;
    let u16_at = |base: u64, off: u64| base.checked_add(off).and_then(|at| reader.u16(at)).ok_or(bad);
    let u32_at = |base: u64, off: u64| base.checked_add(off).and_then(|at| reader.u32(at)).ok_or(bad);
    let u64_at = |base: u64, off: u64| base.checked_add(off).and_then(|at| reader.u64(at)).ok_or(bad);
    let image = u64_at(target.nt_peb(), 0x10)?;
    let nt = image.checked_add(u32_at(image, 0x3c)? as u64).ok_or(bad)?;
    if u32_at(nt, 0)? != PE_SIGNATURE { return Err(bad); }
    let optional = nt.checked_add(24).ok_or(bad)?;
    let (sections, optional_size) = (u16_at(nt, 6)?, u16_at(nt, 20)?);
    if u16_at(optional, 0)? != PE32_PLUS_MAGIC || optional_size < MIN_OPTIONAL_HEADER { return Err(bad); }
    let preferred = u64_at(optional, 24)?;
    let facts = image_policy::Facts {
        transfer: image.checked_add(u32_at(optional, 16)? as u64).ok_or(bad)?,
        maximum_stack: u64_at(optional, 72)?, committed_stack: u64_at(optional, 80)?,
        subsystem: u16_at(optional, 68)? as u32, subsystem_minor: u16_at(optional, 50)?, subsystem_major: u16_at(optional, 48)?,
        os_major: u16_at(optional, 40)?, os_minor: u16_at(optional, 42)?,
        image_characteristics: u16_at(nt, 22)?, dll_characteristics: u16_at(optional, 70)?,
        machine: u16_at(nt, 4)?, contains_code: contains_code(&reader, nt, optional_size as u64, sections as usize),
        image_flags: ((image != preferred) as u8) << 2 | (image <= u32::MAX as u64) as u8,
        loader_flags: u32_at(optional, 104)?, image_size: u32_at(optional, 56)?, checksum: u32_at(optional, 64)?,
    };
    Ok(image_policy::encode(facts))
}

/// The main image's stack header fields, which a thread creation naming
/// no size takes (`nt_process_policy::thread_stack_size`). An unreadable
/// header names none. # C: O(1)
pub fn image_stack(task: &Task) -> crate::nt_process_policy::ImageStack {
    const OPTIONAL_HEADER_OFF: u64 = 24;
    const STACK_RESERVE_OFF: u64 = 72;
    const STACK_COMMIT_OFF: u64 = 80;
    let reader = Reader::of(task, task);
    let header = || -> Option<(u64, u64)> {
        let image = reader.u64(task.nt_peb().checked_add(0x10)?)?;
        let optional = image.checked_add(reader.u32(image.checked_add(0x3c)?)? as u64)?.checked_add(OPTIONAL_HEADER_OFF)?;
        Some((reader.u64(optional.checked_add(STACK_RESERVE_OFF)?)?, reader.u64(optional.checked_add(STACK_COMMIT_OFF)?)?))
    };
    header().map_or_else(Default::default, |(reserve, commit)| crate::nt_process_policy::ImageStack { reserve, commit })
}

fn contains_code(reader: &Reader, nt: u64, optional_size: u64, count: usize) -> bool {
    const MAX_SECTIONS: usize = 96;
    const SECTION_BYTES: u64 = 40;
    const CHARACTERISTICS_OFF: u64 = 36;
    const CNT_CODE: u32 = 0x20;
    let Some(table) = nt.checked_add(24).and_then(|value| value.checked_add(optional_size)) else { return false; };
    (0..count.min(MAX_SECTIONS) as u64).any(|index| table.checked_add(index * SECTION_BYTES + CHARACTERISTICS_OFF)
        .and_then(|at| reader.u32(at)).is_some_and(|flags| flags & CNT_CODE != 0))
}

/// Reads the target's address space: the caller's own through the user
/// access boundary, another process's through its pinned address space.
pub struct Reader { foreign: Option<alloc::sync::Arc<vmm::AddressSpace>> }

impl Reader {
    /// # C: O(1)
    pub fn of(cur: &Task, target: &Task) -> Self {
        let same = alloc::sync::Arc::ptr_eq(&cur.thread_group, &target.thread_group);
        Self { foreign: if same { None } else { target.clone_mm() } }
    }

    /// Fill `out` from `address`; false when any byte is unreadable.
    /// # C: O(len / page)
    pub fn bytes(&self, address: u64, out: &mut [u8]) -> bool {
        let Some(mm) = &self.foreign else { return uaccess::copy_from_user(out, address).is_ok(); };
        if pmm::user_as::prefault_user_range_with_access(mm, address, out.len() as u64, vmm::FaultAccess::Read).is_err() { return false; }
        // SAFETY: `read_foreign_user` copies from the pinned foreign
        // address space into this distinct kernel buffer; the caller holds
        // the query right over the target process.
        unsafe { pmm::user_as::read_foreign_user(mm, address, out, true) == out.len() }
    }

    fn u16(&self, address: u64) -> Option<u16> { let mut b = [0u8; 2]; self.bytes(address, &mut b).then(|| u16::from_le_bytes(b)) }
    fn u32(&self, address: u64) -> Option<u32> { let mut b = [0u8; 4]; self.bytes(address, &mut b).then(|| u32::from_le_bytes(b)) }
    fn u64(&self, address: u64) -> Option<u64> { let mut b = [0u8; 8]; self.bytes(address, &mut b).then(|| u64::from_le_bytes(b)) }
}
