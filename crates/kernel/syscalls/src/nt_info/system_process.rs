//! Process-list and process-id system records (64-bit layouts).

extern crate alloc;

use alloc::vec::Vec;
use super::status::{INFO_LENGTH_MISMATCH, INVALID_CID, INVALID_PARAMETER, SUCCESS};

pub const PROCESS_BYTES: usize = 0x100;
pub const THREAD_BYTES: usize = 0x50;
pub const EXTENDED_THREAD_BYTES: usize = 0x88;
pub const PROCESS_ID_BYTES: u32 = 24;
const VM_AT: usize = 0x70;
const IO_AT: usize = 0xd0;
/// Thread scheduling states in the published record.
pub const THREAD_STATE_RUNNING: u32 = 2;
pub const THREAD_STATE_WAITING: u32 = 5;
pub const THREAD_STATE_TERMINATED: u32 = 4;

/// One thread of a listed process; times in 100 ns units.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Thread { pub kernel: u64, pub user: u64, pub create: u64, pub tid: u64, pub priority: u32, pub base_priority: u32, pub state: u32, pub start: u64, pub teb: u64 }

/// One listed process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Process {
    pub create: u64, pub user: u64, pub kernel: u64, pub base_priority: u32, pub pid: u64, pub parent: u64,
    pub handles: u32, pub session: u32, pub vm: [u8; 96], pub io: [u8; 48], pub name: Vec<u16>, pub threads: Vec<Thread>,
}

fn put(out: &mut [u8], at: usize, bytes: &[u8]) { out[at..at + bytes.len()].copy_from_slice(bytes); }

/// Final path component of an image path, separators `\` or `/`. # C: O(n)
pub fn file_part(path: &[u16]) -> &[u16] {
    let start = path.iter().rposition(|unit| *unit == b'\\' as u16 || *unit == b'/' as u16).map_or(0, |at| at + 1);
    &path[start..]
}

/// Encode the process list for a buffer at `base` of `size` bytes. Returns
/// the bytes to write (empty when the list does not fit), the length to
/// report, and the status. # C: O(processes + threads + name units)
pub fn encode_list(processes: &[Process], extended: bool, base: u64, size: u32) -> (Vec<u8>, u32, u64) {
    let thread_bytes = if extended { EXTENDED_THREAD_BYTES } else { THREAD_BYTES };
    let mut out = Vec::new();
    for (index, process) in processes.iter().enumerate() {
        let at = out.len();
        let names = process.name.len() * 2;
        let record = (PROCESS_BYTES + process.threads.len() * thread_bytes + names + 2 + 7) & !7;
        out.resize(at + record, 0);
        if index + 1 < processes.len() { put(&mut out, at, &(record as u32).to_le_bytes()); }
        put(&mut out, at + 4, &(process.threads.len() as u32).to_le_bytes());
        put(&mut out, at + 0x20, &process.create.to_le_bytes());
        put(&mut out, at + 0x28, &process.user.to_le_bytes());
        put(&mut out, at + 0x30, &process.kernel.to_le_bytes());
        let text = at + PROCESS_BYTES + process.threads.len() * thread_bytes;
        put(&mut out, at + 0x38, &(names as u16).to_le_bytes());
        put(&mut out, at + 0x3a, &((names + 2) as u16).to_le_bytes());
        put(&mut out, at + 0x40, &base.wrapping_add(text as u64).to_le_bytes());
        put(&mut out, at + 0x48, &process.base_priority.to_le_bytes());
        put(&mut out, at + 0x50, &process.pid.to_le_bytes());
        put(&mut out, at + 0x58, &process.parent.to_le_bytes());
        put(&mut out, at + 0x60, &process.handles.to_le_bytes());
        put(&mut out, at + 0x64, &process.session.to_le_bytes());
        put(&mut out, at + VM_AT, &process.vm);
        put(&mut out, at + IO_AT, &process.io);
        for (slot, thread) in process.threads.iter().enumerate() {
            let t = at + PROCESS_BYTES + slot * thread_bytes;
            put(&mut out, t, &thread.kernel.to_le_bytes());
            put(&mut out, t + 0x08, &thread.user.to_le_bytes());
            put(&mut out, t + 0x10, &thread.create.to_le_bytes());
            put(&mut out, t + 0x20, &thread.start.to_le_bytes());
            put(&mut out, t + 0x28, &process.pid.to_le_bytes());
            put(&mut out, t + 0x30, &thread.tid.to_le_bytes());
            put(&mut out, t + 0x38, &thread.priority.to_le_bytes());
            put(&mut out, t + 0x3c, &thread.base_priority.to_le_bytes());
            put(&mut out, t + 0x44, &thread.state.to_le_bytes());
            if extended {
                put(&mut out, t + 0x60, &thread.start.to_le_bytes());
                put(&mut out, t + 0x68, &thread.teb.to_le_bytes());
            }
        }
        for (unit, value) in process.name.iter().enumerate() { put(&mut out, text + unit * 2, &value.to_le_bytes()); }
    }
    let len = out.len() as u32;
    if out.len() > size as usize { return (Vec::new(), len, INFO_LENGTH_MISMATCH); }
    (out, len, SUCCESS)
}

/// `SystemProcessIdInformation` input checks, in order: size, the caller's
/// string must be empty, the process id must be nonzero. # C: O(1)
pub const fn process_id_request(size: u32, name_length: u16, pid: u64) -> Result<(), u64> {
    if size < PROCESS_ID_BYTES { return Err(INFO_LENGTH_MISMATCH); }
    if name_length != 0 { return Err(INVALID_PARAMETER); }
    if pid == 0 { return Err(INVALID_CID); }
    Ok(())
}

/// Whether an image name of `bytes` fits a caller buffer of `maximum`
/// bytes with its terminator; the required maximum is reported either way.
/// # C: O(1)
pub const fn process_id_fit(bytes: u32, maximum: u16) -> (u16, Result<(), u64>) {
    let needed = bytes + 2;
    let report = if needed > u16::MAX as u32 { u16::MAX } else { needed as u16 };
    if needed > maximum as u32 { (report, Err(INFO_LENGTH_MISMATCH)) } else { (report, Ok(())) }
}
