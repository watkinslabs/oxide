//! Clipboard ordinal decoding and result encoding. Every clipboard decision
//! lives in the window-station store and the client read loop; this module
//! decodes arguments and encodes answers and LastErrors.
use ipc::win32_window::ClipboardError;
use ipc::win32_window::clipboard_client::GetOutcome;

pub(crate) const ADD_FORMAT_LISTENER: u64 = 0x131a;
pub(crate) const CHANGE_CLIPBOARD_CHAIN: u64 = 0x1341;
pub(crate) const COUNT_FORMATS: u64 = 0x135b;
pub(crate) const EMPTY_CLIPBOARD: u64 = 0x13a4;
pub(crate) const ENUM_FORMATS: u64 = 0x13be;
pub(crate) const GET_DATA: u64 = 0x13dc;
pub(crate) const GET_FORMAT_NAME: u64 = 0x13dd;
pub(crate) const GET_OWNER: u64 = 0x13df;
pub(crate) const GET_SEQUENCE_NUMBER: u64 = 0x13e0;
pub(crate) const GET_VIEWER: u64 = 0x13e1;
pub(crate) const GET_OPEN_WINDOW: u64 = 0x1422;
pub(crate) const GET_PRIORITY_FORMAT: u64 = 0x1433;
pub(crate) const GET_UPDATED_FORMATS: u64 = 0x1457;
pub(crate) const IS_FORMAT_AVAILABLE: u64 = 0x148f;
pub(crate) const REMOVE_FORMAT_LISTENER: u64 = 0x151b;
pub(crate) const SET_DATA: u64 = 0x1541;
pub(crate) const SET_VIEWER: u64 = 0x1542;

/// `struct get_clipboard_params`: the caller's buffer, its size (answered
/// back as the stored size), the size to retry with (all ones: unmarshal the
/// bytes and record the handle), the entry's sequence number and the
/// data-only flag that bypasses the handle cache.
pub(crate) const GET_PARAMS_DATA: u64 = 0;
pub(crate) const GET_PARAMS_SIZE: u64 = 8;
pub(crate) const GET_PARAMS_DATA_SIZE: u64 = 16;
pub(crate) const GET_PARAMS_SEQNO: u64 = 24;
pub(crate) const GET_PARAMS_DATA_ONLY: u64 = 28;
/// `data_size` value telling the caller to unmarshal what it received.
pub(crate) const DATA_SIZE_UNMARSHAL: u64 = u64::MAX;

/// `struct set_clipboard_params`: the bytes, their size, the cache-only flag
/// and the sequence number the cache entry claims.
pub(crate) const SET_PARAMS_DATA: u64 = 0;
pub(crate) const SET_PARAMS_SIZE: u64 = 8;
pub(crate) const SET_PARAMS_CACHE_ONLY: u64 = 16;
pub(crate) const SET_PARAMS_SEQNO: u64 = 20;

/// Largest single format transfer admitted, so a hostile size cannot ask the
/// kernel to copy an unbounded user buffer.
pub(crate) const MAX_FORMAT_BYTES: u64 = 64 * 1024 * 1024;

/// The list a priority query walks is bounded by the count Windows itself can
/// express through the call's INT parameter.
pub(crate) const MAX_PRIORITY_FORMATS: usize = 4096;

/// Whether one ordinal belongs to the clipboard family. # C: O(1)
pub(crate) const fn claims(ordinal: u64) -> bool {
    matches!(ordinal, ADD_FORMAT_LISTENER | CHANGE_CLIPBOARD_CHAIN | COUNT_FORMATS | EMPTY_CLIPBOARD
        | ENUM_FORMATS | GET_DATA | GET_FORMAT_NAME | GET_OWNER | GET_SEQUENCE_NUMBER | GET_VIEWER
        | GET_OPEN_WINDOW | GET_PRIORITY_FORMAT | GET_UPDATED_FORMATS | IS_FORMAT_AVAILABLE
        | REMOVE_FORMAT_LISTENER | SET_DATA | SET_VIEWER)
}

pub(crate) const ERROR_SUCCESS: u32 = 0;
pub(crate) const ERROR_ACCESS_DENIED: u32 = 5;
pub(crate) const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub(crate) const ERROR_INVALID_PARAMETER: u32 = 87;
pub(crate) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub(crate) const ERROR_MORE_DATA: u32 = 234;
pub(crate) const ERROR_NOACCESS: u32 = 998;
pub(crate) const ERROR_NOT_FOUND: u32 = 1168;
pub(crate) const ERROR_INVALID_OWNER: u32 = 1307;
pub(crate) const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
pub(crate) const ERROR_CLIPBOARD_NOT_OPEN: u32 = 1418;
pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
pub(crate) const STATUS_NO_MEMORY: u64 = 0xc000_0017;
/// A Win32 error carried as an NTSTATUS (customer bit, facility Win32).
const STATUS_WIN32_ERROR: u64 = 0xc001_0000;

/// The LastError one store refusal sets; the client reads each refusal back
/// through the status-to-error table. # C: O(1)
pub(crate) const fn last_error(error: ClipboardError) -> u32 {
    match error {
        ClipboardError::InvalidLockSequence => ERROR_ACCESS_DENIED,
        ClipboardError::NotOpen => ERROR_CLIPBOARD_NOT_OPEN,
        ClipboardError::InvalidParameter | ClipboardError::Pending => ERROR_INVALID_PARAMETER,
        ClipboardError::InvalidWindow => ERROR_INVALID_WINDOW_HANDLE,
        ClipboardError::NoMemory => ERROR_NOT_ENOUGH_MEMORY,
        ClipboardError::NotFound => ERROR_NOT_FOUND,
        ClipboardError::InvalidOwner => ERROR_INVALID_OWNER,
        ClipboardError::BufferOverflow => ERROR_MORE_DATA,
    }
}

/// The NTSTATUS a refused SetClipboardData answers. # C: O(1)
pub(crate) const fn set_status(error: ClipboardError) -> u64 {
    match error {
        ClipboardError::NoMemory => STATUS_NO_MEMORY,
        error => STATUS_WIN32_ERROR | last_error(error) as u64,
    }
}

/// GetUpdatedClipboardFormats: whether `count` identifiers fit, and the
/// LastError a refusal sets. No place to report the count is a fault; a
/// call that passed no buffer is answered only when there is nothing to list.
/// # C: O(1)
pub(crate) const fn updated_formats(out_size: u64, buffer: u64, capacity: u32, count: usize) -> Result<(), u32> {
    if out_size == 0 { return Err(ERROR_NOACCESS); }
    let room = if buffer == 0 { 0 } else { capacity as usize };
    if count <= room { return Ok(()); }
    Err(if buffer == 0 { ERROR_NOACCESS } else { ERROR_INSUFFICIENT_BUFFER })
}

/// GetPriorityClipboardFormat's answer before the list is read: an empty
/// clipboard answers zero whatever the list, an empty list -1. # C: O(1)
pub(crate) const fn priority_precheck(clipboard_empty: bool, count: i32, list: u64) -> Option<i64> {
    if clipboard_empty { return Some(0); }
    if count <= 0 || list == 0 { return Some(-1); }
    None
}

/// What one client read leaves in `struct get_clipboard_params` and answers.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct GetParamsReply { pub ret: u64, pub size: u64, pub data_size: Option<u64>, pub seqno: Option<u32>,
    pub copy: bool, pub last_error: Option<u32> }

/// Encode one read outcome for the caller's record: the stored size always,
/// the bytes for a data-only answer or an unmarshal request, the retry size
/// for an overflow. # C: O(1)
pub(crate) const fn get_params_reply(outcome: GetOutcome, size: u64, data: u64) -> GetParamsReply {
    let base = GetParamsReply { ret: 0, size, data_size: None, seqno: None, copy: false, last_error: None };
    match outcome {
        GetOutcome::Handle(handle) => GetParamsReply { ret: handle, ..base },
        GetOutcome::Bytes => GetParamsReply { ret: data, copy: true, ..base },
        GetOutcome::Unmarshal { seqno } => GetParamsReply { seqno: Some(seqno), data_size: Some(DATA_SIZE_UNMARSHAL), copy: true, ..base },
        GetOutcome::Overflow { size } => GetParamsReply { data_size: Some(size), ..base },
        GetOutcome::Failed(error) => GetParamsReply { last_error: Some(last_error(error)), ..base },
        GetOutcome::Empty => base,
    }
}

#[cfg(target_os = "oxide-kernel")]
#[path = "clipboard_raw/kernel.rs"]
pub(crate) mod kernel;

#[cfg(test)]
#[path = "tests/clipboard_raw.rs"]
mod tests;
