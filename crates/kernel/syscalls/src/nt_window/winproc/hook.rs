//! `win_hook_params`: the record the client's hook callback receives, with
//! the hook's module name, a copied lParam record and, for the procedure
//! hooks, the packed message that record's lParam names.
use alloc::vec::Vec;
use super::memory::put;
use super::params::align;
use super::uapi::*;

/// One hook procedure call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HookCall<'a> {
    pub proc: u64, pub handle: u64, pub id: i32, pub code: i32, pub wparam: u64,
    /// The caller's lParam; the receiver replaces it with a copied record's address.
    pub lparam: u64,
    pub prev_unicode: bool, pub next_unicode: bool,
    /// Module the procedure is relative to; empty for an absolute procedure.
    pub module: &'a [u16],
}

/// The callback payload. `record` is the lParam record copied after the
/// module name; `message` the packed message after it, carried only with a
/// record, in which case the receiver points lParam at the copied record.
/// # C: O(module + record + message)
pub(crate) fn payload(call: &HookCall<'_>, record: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let module = call.module.iter().position(|unit| *unit == 0).map_or(call.module, |end| &call.module[..end]);
    let mut size = HOOK_MODULE.checked_add(module.len().checked_add(1)?.checked_mul(2)?)?;
    let (mut record_at, mut message_at) = (0, 0);
    if !record.is_empty() {
        record_at = align(size);
        size = record_at.checked_add(record.len())?;
        if !message.is_empty() {
            message_at = align(size);
            size = message_at.checked_add(message.len())?;
        }
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).ok()?;
    bytes.resize(size, 0);
    put(&mut bytes, HOOK_PROC, &call.proc.to_le_bytes());
    put(&mut bytes, HOOK_HANDLE, &call.handle.to_le_bytes());
    put(&mut bytes, HOOK_ID, &call.id.to_le_bytes());
    put(&mut bytes, HOOK_CODE, &call.code.to_le_bytes());
    put(&mut bytes, HOOK_WPARAM, &call.wparam.to_le_bytes());
    put(&mut bytes, HOOK_LPARAM, &call.lparam.to_le_bytes());
    put(&mut bytes, HOOK_PREV_UNICODE, &(call.prev_unicode as u32).to_le_bytes());
    put(&mut bytes, HOOK_NEXT_UNICODE, &(call.next_unicode as u32).to_le_bytes());
    for (index, unit) in module.iter().enumerate() { put(&mut bytes, HOOK_MODULE + index * 2, &unit.to_le_bytes()); }
    if !record.is_empty() { bytes[record_at..record_at + record.len()].copy_from_slice(record); }
    if record_at != 0 && !message.is_empty() { bytes[message_at..].copy_from_slice(message); }
    Some(bytes)
}

/// Whether one more nested hook call is admitted at `depth`. # C: O(1)
pub(crate) const fn admit_hook(depth: u32) -> bool { depth < MAX_HOOK_RECURSION }

/// `CWPSTRUCT` image. # C: O(1)
pub(crate) fn cwp(hwnd: u64, message: u32, wparam: u64, lparam: u64) -> [u8; CWP_BYTES] {
    let mut bytes = [0u8; CWP_BYTES];
    put(&mut bytes, 0, &lparam.to_le_bytes());
    put(&mut bytes, 8, &wparam.to_le_bytes());
    put(&mut bytes, 16, &message.to_le_bytes());
    put(&mut bytes, 24, &hwnd.to_le_bytes());
    bytes
}

/// `CWPRETSTRUCT` image: the result, then a `CWPSTRUCT`'s fields. # C: O(1)
pub(crate) fn cwpret(result: u64, hwnd: u64, message: u32, wparam: u64, lparam: u64) -> [u8; CWPRET_BYTES] {
    let mut bytes = [0u8; CWPRET_BYTES];
    put(&mut bytes, 0, &result.to_le_bytes());
    bytes[LRESULT_BYTES..].copy_from_slice(&cwp(hwnd, message, wparam, lparam));
    bytes
}
