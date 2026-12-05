//! `PS_ATTRIBUTE_LIST` decoding and the admission decisions of native process
//! creation. Ungated: the creation transaction is target-only, and every rule
//! here would otherwise be untestable. The shim copies each 32-byte record;
//! this module decides which records matter and what their values mean.

extern crate alloc;
use alloc::string::String;

/// Attribute-number flag: the record applies to the initial thread.
pub(crate) const PS_ATTRIBUTE_THREAD: u64 = 0x0001_0000;
/// Attribute-number flag: the record is caller input, not an output slot.
pub(crate) const PS_ATTRIBUTE_INPUT: u64 = 0x0002_0000;
/// Attribute-number flag: the attribute may be supplied more than once.
pub(crate) const PS_ATTRIBUTE_ADDITIVE: u64 = 0x0004_0000;

pub(crate) const PS_ATTRIBUTE_PARENT_PROCESS: u64 = PS_ATTRIBUTE_INPUT | PS_ATTRIBUTE_ADDITIVE;
pub(crate) const PS_ATTRIBUTE_DEBUG_PORT: u64 = 1 | PS_ATTRIBUTE_INPUT | PS_ATTRIBUTE_ADDITIVE;
pub(crate) const PS_ATTRIBUTE_TOKEN: u64 = 2 | PS_ATTRIBUTE_INPUT | PS_ATTRIBUTE_ADDITIVE;
pub(crate) const PS_ATTRIBUTE_CLIENT_ID: u64 = 3 | PS_ATTRIBUTE_THREAD;
pub(crate) const PS_ATTRIBUTE_TEB_ADDRESS: u64 = 4 | PS_ATTRIBUTE_THREAD;
pub(crate) const PS_ATTRIBUTE_IMAGE_NAME: u64 = 5 | PS_ATTRIBUTE_INPUT;
pub(crate) const PS_ATTRIBUTE_IMAGE_INFO: u64 = 6;
pub(crate) const PS_ATTRIBUTE_HANDLE_LIST: u64 = 11 | PS_ATTRIBUTE_INPUT;
pub(crate) const PS_ATTRIBUTE_JOB_LIST: u64 = 19 | PS_ATTRIBUTE_INPUT;
pub(crate) const PS_ATTRIBUTE_MACHINE_TYPE: u64 = 28 | PS_ATTRIBUTE_INPUT | PS_ATTRIBUTE_ADDITIVE;

/// `TotalLength` header word preceding the records.
pub(crate) const LIST_HEADER_BYTES: u64 = 8;
/// One x64 `PS_ATTRIBUTE`: number, size, value/pointer, return-length pointer.
pub(crate) const RECORD_BYTES: u64 = 32;
/// Kernel copy bound on the record count; far above any caller's list.
pub(crate) const MAX_RECORDS: u64 = 64;
/// `CLIENT_ID` = two pointer-sized ids.
pub(crate) const CLIENT_ID_BYTES: u64 = 16;

pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub(crate) const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;

/// `IMAGE_FILE_MACHINE_*` of the only user ABI this kernel runs natively.
#[cfg(target_arch = "aarch64")]
pub(crate) const NATIVE_MACHINE: u16 = 0xaa64;
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const NATIVE_MACHINE: u16 = 0x8664;

/// One raw record as the caller laid it out.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PsAttribute { pub attribute: u64, pub size: u64, pub value: u64, pub return_length: u64 }

/// The records creation consumes, selected by attribute number. Later
/// duplicates replace earlier ones; unknown numbers are ignored.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CreateAttributes {
    pub image_name: Option<PsAttribute>,
    pub client_id: Option<PsAttribute>,
    pub image_info: Option<PsAttribute>,
    pub parent: Option<u64>,
    pub debug: Option<u64>,
    pub token: Option<u64>,
    pub handle_list: Option<PsAttribute>,
    pub job_list: Option<PsAttribute>,
    pub machine: u16,
}

/// Record count carried by `TotalLength`; a partial trailing record is not
/// a record. `None` when the header cannot hold the length word or exceeds
/// the kernel copy bound. # C: O(1)
pub(crate) fn record_count(total_length: u64) -> Option<u64> {
    let count = total_length.checked_sub(LIST_HEADER_BYTES)? / RECORD_BYTES;
    (count <= MAX_RECORDS).then_some(count)
}

/// Select the creation inputs and output slots from the copied records.
/// A handle list is consumed only when the caller asked for inheritance.
/// # C: O(records)
pub(crate) fn select(records: &[PsAttribute], inherit_handles: bool) -> CreateAttributes {
    let mut out = CreateAttributes::default();
    for record in records {
        match record.attribute {
            PS_ATTRIBUTE_PARENT_PROCESS => out.parent = Some(record.value),
            PS_ATTRIBUTE_DEBUG_PORT => out.debug = Some(record.value),
            PS_ATTRIBUTE_IMAGE_NAME => out.image_name = Some(*record),
            PS_ATTRIBUTE_TOKEN => out.token = Some(record.value),
            PS_ATTRIBUTE_HANDLE_LIST => if inherit_handles { out.handle_list = Some(*record); },
            PS_ATTRIBUTE_JOB_LIST => out.job_list = Some(*record),
            PS_ATTRIBUTE_MACHINE_TYPE => out.machine = record.value as u16,
            PS_ATTRIBUTE_CLIENT_ID => out.client_id = Some(*record),
            PS_ATTRIBUTE_IMAGE_INFO => out.image_info = Some(*record),
            // The TEB output slot is left unwritten, as every other record
            // number this transaction does not consume.
            PS_ATTRIBUTE_TEB_ADDRESS => {}
            _ => {}
        }
    }
    out
}

/// Decode and admit one copied list: every record the caller declared, the
/// image name present with a well-formed length, and the requested machine
/// startable. `PS_CREATE_INFO.Size` is not an input: both user-mode creation
/// paths pass the record uninitialized and the kernel only writes it.
/// # C: O(records)
pub(crate) fn admit(records: &[PsAttribute], inherit_handles: bool) -> Result<CreateAttributes, u64> {
    let attrs = select(records, inherit_handles);
    let image = attrs.image_name.ok_or(STATUS_INVALID_PARAMETER)?;
    if !image_name_length_valid(image.size) || image.value == 0 { return Err(STATUS_INVALID_PARAMETER); }
    admit_machine(attrs.machine, NATIVE_MACHINE)?;
    Ok(attrs)
}

/// Admit the requested process machine. Zero takes the image's own machine;
/// the native machine is the only one this kernel starts a process as,
/// because no emulated-ABI layer exists to host another. # C: O(1)
pub(crate) fn admit_machine(requested: u16, native: u16) -> Result<u16, u64> {
    match requested {
        0 => Ok(native),
        machine if machine == native => Ok(machine),
        _ => Err(STATUS_NOT_SUPPORTED),
    }
}

/// Parent process id a process reports: the process its NT creation was
/// made under (the parent attribute, else the creator), or, for a process
/// no NT creation made (zero), its creating task's id. # C: O(1)
pub(crate) const fn reported_parent(nt_parent: u32, unix_parent: u32) -> u32 {
    if nt_parent != 0 { nt_parent } else { unix_parent }
}

/// Bytes an output record receives: the smaller of its slot and the record.
/// # C: O(1)
pub(crate) fn output_bytes(slot: u64, record: u64) -> u64 { slot.min(record) }

/// Image-name payload length check before the user copy. # C: O(1)
pub(crate) fn image_name_length_valid(size: u64) -> bool {
    size != 0 && size <= u16::MAX as u64 && size & 1 == 0
}

/// Translate the NT image name into the VFS path to open and the DOS spelling
/// the child's PEB carries. Both come from the one NT path owner. # C: O(len)
pub(crate) fn image_paths(units: &[u16]) -> Option<(String, String)> {
    let raw = crate::nt_path::decode_utf16(units)?;
    let vfs = crate::nt_path::normalize_absolute_path(&raw)?;
    let dos = crate::nt_path::render_windows_path(&vfs)?;
    Some((vfs, dos))
}

/// Descriptors a new NT process starts with: its creator's table as an exec
/// leaves it, close-on-exec entries dropped. Every child gets one, whether or
/// not it inherits NT handles: that flag governs the NT handle table, while
/// the child's native loader opens its Unix-side libraries through these
/// descriptors before any NT code runs. # C: O(N_fds)
pub(crate) fn child_descriptors(parent: &vfs::FdTable) -> vfs::FdTable {
    let table = parent.fork_clone();
    table.close_on_exec();
    table
}

/// Bound on a handle-list record's entries; a process table holds fewer.
pub(crate) const MAX_HANDLE_LIST: u64 = 1 << 16;
/// One x64 `HANDLE` in a handle-list record.
const HANDLE_BYTES: u64 = 8;

/// Entries a handle-list record of `size` bytes carries; `None` for a
/// size no list of whole handles within the bound has. # C: O(1)
pub(crate) fn handle_list_count(size: u64) -> Option<u64> {
    (size % HANDLE_BYTES == 0 && size / HANDLE_BYTES <= MAX_HANDLE_LIST).then_some(size / HANDLE_BYTES)
}

/// Whether the child's `ConsoleHandle` is a parent handle the child gets
/// a duplicate of. Zero (no console) and the negative allocation and
/// shell markers pass through unchanged. # C: O(1)
pub(crate) fn console_is_handle(console: u64) -> bool {
    let value = console as i64;
    value > 0 && value <= i32::MAX as i64
}

#[cfg(test)]
#[path = "tests/nt_process_create_attrs.rs"]
mod tests;
