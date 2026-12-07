//! Pipe-name and `FSCTL_PIPE_WAIT` decoding for the named-pipe adapter.
//!
//! A name reaches the named-pipe device through the object namespace (the
//! DOS `PIPE` link, or a root handle naming the device). The device itself
//! is named without a trailing separator, its root directory with one;
//! anything below it is one pipe name.

use alloc::string::String;

use sched::nt_object::pipe_uapi::{NAMED_PIPE_DEVICE, STATUS_INVALID_PARAMETER};

/// What one open or create names on the named-pipe device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PipeTarget {
    /// The device itself; `root` when named with a trailing separator, the
    /// root directory `FSCTL_PIPE_WAIT` is issued on.
    Device { root: bool },
    /// One pipe, by its resolved object path.
    Pipe(String),
}

fn device(path: &str) -> bool { path.eq_ignore_ascii_case(NAMED_PIPE_DEVICE) }

/// Classify `name` (relative to `root` when present) after `resolve` follows
/// object-namespace links. Separators ending the name are not resolved:
/// on the device they name its root directory, below it they belong to the
/// pipe name (`wine-test\` and `\` are pipe names). `None`: the name is
/// not on the pipe device. # C: O(path × links)
pub fn classify(root: Option<&str>, name: &str, resolve: impl Fn(&str) -> Option<String>) -> Option<PipeTarget> {
    let trimmed = name.trim_end_matches('\\');
    let (head, trailing) = match (trimmed.is_empty(), name.is_empty()) {
        (false, _) => (crate::nt_directory_abi::join_path(root, trimmed).ok()?, &name[trimmed.len()..]),
        (true, true) => (crate::nt_directory_abi::normalize_path(root?)?, ""),
        (true, false) => (crate::nt_directory_abi::normalize_path(root?)?, name),
    };
    let mut path = resolve(&head)?;
    path.push_str(trailing);
    if device(&path) { return Some(PipeTarget::Device { root: false }); }
    if path.len() == NAMED_PIPE_DEVICE.len() + 1 && device(&path[..NAMED_PIPE_DEVICE.len()]) { return Some(PipeTarget::Device { root: true }); }
    sched::nt_object::namespace::pipe_name(&path)?;
    Some(PipeTarget::Pipe(path))
}

/// `FILE_PIPE_WAIT_FOR_BUFFER` header bytes before the name.
const WAIT_NAME_OFFSET: usize = 14;
/// `sizeof(FILE_PIPE_WAIT_FOR_BUFFER)` including one name unit and padding.
const WAIT_BUFFER_MIN: usize = 16;

/// Decoded `FSCTL_PIPE_WAIT` input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PipeWaitRequest {
    /// Pipe path on the device.
    pub path: String,
    /// Caller's timeout; `None` selects the pipe's default.
    pub timeout: Option<i64>,
}

/// Decode `FILE_PIPE_WAIT_FOR_BUFFER { LARGE_INTEGER Timeout; ULONG
/// NameLength; BOOLEAN TimeoutSpecified; WCHAR Name[] }`. # C: O(name)
pub fn wait_request(input: &[u8]) -> Result<PipeWaitRequest, u32> {
    if input.len() < WAIT_BUFFER_MIN { return Err(STATUS_INVALID_PARAMETER); }
    let timeout = i64::from_le_bytes(input[0..8].try_into().map_err(|_| STATUS_INVALID_PARAMETER)?);
    let length = u32::from_le_bytes(input[8..12].try_into().map_err(|_| STATUS_INVALID_PARAMETER)?) as usize & !1;
    let end = WAIT_NAME_OFFSET.checked_add(length).ok_or(STATUS_INVALID_PARAMETER)?;
    if input.len() < end { return Err(STATUS_INVALID_PARAMETER); }
    let units: alloc::vec::Vec<u16> = input[WAIT_NAME_OFFSET..end].chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let name = String::from_utf16(&units).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let mut path = String::from(NAMED_PIPE_DEVICE);
    path.push('\\');
    path.push_str(&name);
    Ok(PipeWaitRequest { path, timeout: (input[12] != 0).then_some(timeout) })
}

#[cfg(test)]
#[path = "tests/nt_pipe_name.rs"]
mod tests;
