//! The x64 `DBGUI_WAIT_STATE_CHANGE` record `NtWaitForDebugEvent` writes,
//! and the statuses of the debug services' argument checks. Ungated so the
//! record layout is tested hosted.
//!
//! Layout: `NewState` at 0, `AppClientId` (process, thread) at 8 and 16,
//! the state's own record at 24. Create-thread: thread handle, then the
//! start address at 40. Create-process: process and thread handles, then
//! the file handle at 48, image base at 56, debug-info offset and size at
//! 64 and 68, start address at 80. Exit: the status at 24. Exception: the
//! exception record (code, flags, record, address, parameter count, then
//! the parameters from 56) and the first-chance word at 176. Load-image:
//! file handle, base, debug-info offset and size, name pointer at 48.
//! Unload-image: the base at 24.

extern crate alloc;
use alloc::vec::Vec;

/// Bytes of the record.
pub(crate) const STATE_CHANGE_BYTES: usize = 184;
const INFO: usize = 24;
/// `EXCEPTION_MAXIMUM_PARAMETERS`.
pub(crate) const MAX_PARAMETERS: usize = 15;
/// `DebugObjectKillProcessOnExitInformation`.
pub(crate) const KILL_ON_EXIT_CLASS: u32 = 1;
pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub(crate) const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;

/// One state change with the handles the debugger's table now holds.
pub(crate) enum Change {
    CreateThread { thread: u32, start: u64 },
    CreateProcess { process: u32, thread: u32, file: u32, base: u64, debug_offset: u32, debug_size: u32, start: u64 },
    Exit { code: u32 },
    Exception { first: bool, code: u32, flags: u32, record: u64, address: u64, params: Vec<u64> },
    LoadDll { file: u32, base: u64, debug_offset: u32, debug_size: u32, name: u64 },
    UnloadDll { base: u64 },
}

fn put(out: &mut [u8], at: usize, bytes: &[u8]) { out[at..at + bytes.len()].copy_from_slice(bytes); }

/// The record for `state` of thread `tid` in process `pid`. # C: O(1)
pub(crate) fn state_change(state: u32, pid: u32, tid: u32, change: &Change) -> [u8; STATE_CHANGE_BYTES] {
    let mut out = [0u8; STATE_CHANGE_BYTES];
    put(&mut out, 0, &state.to_le_bytes());
    put(&mut out, 8, &u64::from(pid).to_le_bytes());
    put(&mut out, 16, &u64::from(tid).to_le_bytes());
    match change {
        Change::CreateThread { thread, start } => { put(&mut out, INFO, &u64::from(*thread).to_le_bytes()); put(&mut out, 40, &start.to_le_bytes()); }
        Change::CreateProcess { process, thread, file, base, debug_offset, debug_size, start } => {
            put(&mut out, INFO, &u64::from(*process).to_le_bytes());
            put(&mut out, 32, &u64::from(*thread).to_le_bytes());
            put(&mut out, 48, &u64::from(*file).to_le_bytes());
            put(&mut out, 56, &base.to_le_bytes());
            put(&mut out, 64, &debug_offset.to_le_bytes());
            put(&mut out, 68, &debug_size.to_le_bytes());
            put(&mut out, 80, &start.to_le_bytes());
        }
        Change::Exit { code } => put(&mut out, INFO, &code.to_le_bytes()),
        Change::Exception { first, code, flags, record, address, params } => {
            put(&mut out, INFO, &code.to_le_bytes());
            put(&mut out, INFO + 4, &flags.to_le_bytes());
            put(&mut out, INFO + 8, &record.to_le_bytes());
            put(&mut out, INFO + 16, &address.to_le_bytes());
            let count = params.len().min(MAX_PARAMETERS);
            put(&mut out, INFO + 24, &(count as u32).to_le_bytes());
            for (index, param) in params.iter().take(count).enumerate() { put(&mut out, INFO + 32 + 8 * index, &param.to_le_bytes()); }
            put(&mut out, 176, &u32::from(*first).to_le_bytes());
        }
        Change::LoadDll { file, base, debug_offset, debug_size, name } => {
            put(&mut out, INFO, &u64::from(*file).to_le_bytes());
            put(&mut out, 32, &base.to_le_bytes());
            put(&mut out, 40, &debug_offset.to_le_bytes());
            put(&mut out, 44, &debug_size.to_le_bytes());
            put(&mut out, 48, &name.to_le_bytes());
        }
        Change::UnloadDll { base } => put(&mut out, INFO, &base.to_le_bytes()),
    }
    out
}

/// `DBG_EXCEPTION_HANDLED` and `DBG_CONTINUE` resume the thread
/// undispatched. # C: O(1)
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) const fn continues(status: u32) -> bool { matches!(status, 0x0001_0001 | 0x0001_0002) }

/// `NtSetInformationDebugObject`'s checks before the handle: only the
/// kill-on-exit class, a four-byte buffer (else the needed length is
/// reported), and no flag but kill-on-close. Returns the flags. # C: O(1)
pub(crate) const fn set_information(class: u32, length: u32, flags: u32, kill_on_close: u32) -> Result<u32, (u64, bool)> {
    if class != KILL_ON_EXIT_CLASS { return Err((STATUS_INVALID_PARAMETER, false)); }
    if length != 4 { return Err((STATUS_INFO_LENGTH_MISMATCH, true)); }
    if flags & !kill_on_close != 0 { return Err((STATUS_INVALID_PARAMETER, false)); }
    Ok(flags)
}

#[cfg(test)]
#[path = "tests/nt_debug_record.rs"]
mod tests;
