//! Variable-length process records, read from the target's process
//! parameters and handle table, and the image record its main image section
//! published at process start.

extern crate alloc;

use alloc::vec::Vec;
use sched::Task;

use super::exec_common::report;
use super::process_query::Record;
use super::records::{unicode_header, utf16_bytes};
use super::status::{ACCESS_VIOLATION, INFO_LENGTH_MISMATCH, INVALID_HANDLE, INVALID_PARAMETER, SUCCESS};
use crate::nt_process_command_line as command_line;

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

/// `SECTION_IMAGE_INFORMATION` of the process's main image: the record its
/// image section reported at its view when the process started
/// (`pe_modules::process_image`), never the mapped headers, which an IL-only
/// image's runtime rewrites in place. # C: O(1)
pub fn image_information(target: &Task) -> Result<[u8; pe::SECTION_IMAGE_INFORMATION_BYTES], u64> {
    process_image(target).map(|info| info.encode()).ok_or(INVALID_PARAMETER)
}

/// The main image's stack header fields, which a thread creation naming
/// no size takes (`nt_process_policy::thread_stack_size`). A process
/// without a recorded image names none. # C: O(1)
pub fn image_stack(task: &Task) -> crate::nt_process_policy::ImageStack {
    process_image(task).map_or_else(Default::default, |info|
        crate::nt_process_policy::ImageStack { reserve: info.maximum_stack_size, commit: info.committed_stack_size })
}

fn process_image(task: &Task) -> Option<pe::ImageInformation> {
    task.clone_mm().and_then(|mm| elf_load::pe_modules::process_image(mm.root_pa()))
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

    fn u32(&self, address: u64) -> Option<u32> { let mut b = [0u8; 4]; self.bytes(address, &mut b).then(|| u32::from_le_bytes(b)) }
    fn u64(&self, address: u64) -> Option<u64> { let mut b = [0u8; 8]; self.bytes(address, &mut b).then(|| u64::from_le_bytes(b)) }
}
