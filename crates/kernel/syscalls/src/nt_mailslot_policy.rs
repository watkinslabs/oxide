//! Mailslot service decisions, ungated: what a name targets, the rights each
//! end's handle holds, the read timeout and its deadline, and information
//! admission.

use alloc::string::String;
use sched::nt_object::mailslot_uapi::{FILE_GENERIC_READ, FILE_GENERIC_WRITE, QUERY_INFORMATION_SIZE, READ_TIMEOUT_NONE,
    STATUS_INFO_LENGTH_MISMATCH, STATUS_NOT_IMPLEMENTED, MAILSLOT_DEVICE};

/// What one open or create names on the mailslot device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MailslotTarget {
    /// The device itself.
    Device,
    /// One mailslot, by its resolved object path.
    Slot(String),
}

/// Classify `name` (relative to `root` when present) after `resolve`
/// follows object-namespace links; `None` off the mailslot device.
/// # C: O(path × links)
pub(crate) fn classify(root: Option<&str>, name: &str, resolve: impl Fn(&str) -> Option<String>) -> Option<MailslotTarget> {
    let body = name.strip_suffix('\\').filter(|body| !body.is_empty()).unwrap_or(name);
    let path = if body.is_empty() { crate::nt_directory_abi::normalize_path(root?)? } else { crate::nt_directory_abi::join_path(root, body).ok()? };
    let resolved = resolve(&path)?;
    if resolved.eq_ignore_ascii_case(MAILSLOT_DEVICE) { return Some(MailslotTarget::Device); }
    sched::nt_object::mailslot_name(&resolved)?;
    Some(MailslotTarget::Slot(resolved))
}

/// Whether a create resolves under the mailslot device at all: a create
/// elsewhere is an invalid name, not a missing one. # C: O(1)
pub(crate) fn create_path(target: Option<MailslotTarget>) -> Result<String, u32> {
    match target { Some(MailslotTarget::Slot(path)) => Ok(path), _ => Err(STATUS_OBJECT_NAME_INVALID) }
}
const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;

/// Rights the mailslot's own handle holds: no more than reading. # C: O(1)
pub(crate) const fn reader_access(desired: u32) -> u32 { crate::nt_file_policy::granted_access(desired) & FILE_GENERIC_READ }
/// Rights a writer handle holds: no more than writing. # C: O(1)
pub(crate) const fn writer_access(desired: u32) -> u32 { crate::nt_file_policy::granted_access(desired) & FILE_GENERIC_WRITE }

/// The timeout a create stores: none given waits forever. # C: O(1)
pub(crate) const fn read_timeout(given: Option<i64>) -> i64 { match given { Some(timeout) => timeout, None => READ_TIMEOUT_NONE } }

/// Monotonic deadline of a synchronous read under `timeout` (0: none). A
/// zero timeout fails before any wait; `deadline_of` maps an NT due time.
/// # C: O(1)
pub(crate) fn read_deadline(timeout: i64, deadline_of: impl Fn(i64) -> Option<u64>) -> u64 {
    if timeout == READ_TIMEOUT_NONE || timeout == 0 { return 0; }
    deadline_of(timeout).unwrap_or(0)
}

/// `FileMailslotQueryInformation` admission: the record's size first, then
/// only the mailslot's own handle answers it. # C: O(1)
pub(crate) const fn admit_query(reader: bool, length: u32) -> Result<(), u32> {
    if (length as usize) < QUERY_INFORMATION_SIZE { return Err(STATUS_INFO_LENGTH_MISMATCH); }
    if !reader { return Err(STATUS_NOT_IMPLEMENTED); }
    Ok(())
}

#[cfg(test)]
#[path = "tests/nt_mailslot_policy.rs"]
mod tests;
