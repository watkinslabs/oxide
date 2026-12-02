//! `WH_CBT` hook codes and lParam records. Every CBT offer goes through
//! `kernel::call_cbt`: a nonzero hook answer vetoes the operation.
use super::memory::put;
use super::uapi::LRESULT_BYTES;

pub(crate) const HCBT_MINMAX: i32 = 1;
pub(crate) const HCBT_CREATEWND: i32 = 3;
pub(crate) const HCBT_DESTROYWND: i32 = 4;
pub(crate) const HCBT_ACTIVATE: i32 = 5;
pub(crate) const HCBT_SYSCOMMAND: i32 = 8;
pub(crate) const HCBT_SETFOCUS: i32 = 9;
/// `CBTACTIVATESTRUCT` on the 64-bit ABI: `fMouse`, padding, `hWndActive`.
pub(crate) const CBT_ACTIVATE_BYTES: usize = 16;
const CBT_ACTIVATE_ACTIVE: usize = 8;

/// The lParam one CBT offer carries.
pub(crate) enum CbtParam<'a> {
    /// A plain value (HCBT_MINMAX's command, HCBT_SETFOCUS's previous window).
    Value(u64),
    /// A record copied to the hook and copied back when the hook's reply
    /// returns it whole (HCBT_ACTIVATE).
    Record(&'a mut [u8]),
    /// HCBT_CREATEWND: the window's `CREATESTRUCT` (kernel record), handed to
    /// the hook packed as WM_CREATE's lParam; nothing is copied back.
    Create(&'a mut [u8]),
}

/// `CBTACTIVATESTRUCT` image. # C: O(1)
pub(crate) fn activate_record(mouse: bool, active: u64) -> [u8; CBT_ACTIVATE_BYTES] {
    let mut bytes = [0u8; CBT_ACTIVATE_BYTES];
    put(&mut bytes, 0, &u32::from(mouse).to_le_bytes());
    put(&mut bytes, CBT_ACTIVATE_ACTIVE, &active.to_le_bytes());
    bytes
}

/// Whether a hook reply of `reply_len` bytes carries the record back: exactly
/// the result followed by the whole record. # C: O(1)
pub(crate) const fn record_returned(reply_len: usize, record_len: usize) -> bool {
    record_len != 0 && reply_len == LRESULT_BYTES + record_len
}

/// A CBT hook vetoes its operation by answering nonzero. # C: O(1)
pub(crate) const fn vetoed(result: u64) -> bool { result != 0 }
