//! The eleven-argument thread-creation record.
//!
//! Thread creation declares eleven arguments: six arrive in the caller's
//! argument slots and five more are words of the caller's own frame. Reading
//! only the first six leaves every argument past the first naming its
//! neighbour — the access mask read as the process handle, the object
//! attributes read as the start routine, the start routine read as the stack
//! size — and the two arguments that actually size the stack are never read
//! at all.
//!
//! The flags word is a ULONG in a frame slot, so its upper half keeps
//! whatever the frame held before the caller's word-wide store. Flags this
//! kernel does not act on are not a caller error: a runtime asks for loader
//! and debugger behaviour this personality does not implement, and refusing
//! the word refuses the thread.

/// The thread starts suspended and runs at its creator's next resume.
pub const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u32 = 0x0000_0001;
/// The new thread skips the per-thread attach callbacks.
pub const THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH: u32 = 0x0000_0002;
/// The new thread is not reported to an attached debugger.
#[allow(dead_code)] // creation behaviour this personality does not act on; never a refusal
pub const THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER: u32 = 0x0000_0004;
/// The new thread is a loader worker.
#[allow(dead_code)] // creation behaviour this personality does not act on; never a refusal
pub const THREAD_CREATE_FLAGS_LOADER_WORKER: u32 = 0x0000_0010;
/// The new thread does not run loader initialisation.
pub const THREAD_CREATE_FLAGS_SKIP_LOADER_INIT: u32 = 0x0000_0020;
/// The new thread runs even while the process is frozen.
pub const THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE: u32 = 0x0000_0040;

/// One decoded creation request.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Args {
    pub handle: u64,
    pub desired_access: u32,
    pub attributes: u64,
    pub process: u64,
    pub start: u64,
    pub parameter: u64,
    pub flags: u32,
    pub zero_bits: u64,
    pub stack_commit: u64,
    pub stack_reserve: u64,
    pub attribute_list: u64,
}

/// The record one call carries: six argument slots and five frame words, each
/// narrowed to its own declared width. The access mask and the flags are
/// halves; every other argument is a pointer, a handle or an address-sized
/// count and keeps its whole slot.
/// # C: O(1)
pub fn args(registers: [u64; 6], frame: [u64; 5]) -> Args {
    Args {
        handle: registers[0], desired_access: registers[1] as u32, attributes: registers[2],
        process: registers[3], start: registers[4], parameter: registers[5],
        flags: frame[0] as u32, zero_bits: frame[1], stack_commit: frame[2],
        stack_reserve: frame[3], attribute_list: frame[4],
    }
}

/// Whether the requested address-bit reservation is one no address space can
/// satisfy: a count naming more high bits than an address has, but short of
/// the width at which the argument means an address mask instead.
/// # C: O(1)
pub const fn zero_bits_refused(zero_bits: u64) -> bool { zero_bits > 21 && zero_bits < 32 }

/// Whether the new thread starts suspended. No creation flag is a refusal.
/// # C: O(1)
pub const fn starts_suspended(flags: u32) -> bool {
    flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED != 0
}

/// Whether the new thread starts hidden from debuggers, as a later
/// `ThreadHideFromDebugger` set would leave it. # C: O(1)
pub const fn hidden_from_debugger(flags: u32) -> bool {
    flags & THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER != 0
}

/// Whether process-wide suspension passes the new thread by. # C: O(1)
pub const fn bypasses_process_freeze(flags: u32) -> bool {
    flags & THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE != 0
}

pub const STATUS_SUCCESS: u64 = 0;
/// An attribute list or output the caller named cannot be read or written.
pub const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
/// Answer to a zero-bits count `zero_bits_refused` names: the third parameter
/// is invalid.
pub const STATUS_INVALID_PARAMETER_3: u64 = 0xc000_00f1;

/// Offset of the environment block's per-thread loader flags word.
pub const TEB_SAME_FLAGS_OFFSET: u64 = 0x17ee;
/// Loader-flag bits the creation flags set: thread attach skipped, loader
/// initialisation skipped.
pub const TEB_SKIP_THREAD_ATTACH: u16 = 1 << 3;
pub const TEB_SKIP_LOADER_INIT: u16 = 1 << 14;

/// The loader-flag bits a creation sets in the new thread's environment block.
/// The other creation flags describe debugger and freeze behaviour and leave
/// the block alone.
/// # C: O(1)
pub const fn teb_loader_flags(flags: u32) -> u16 {
    (if flags & THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH != 0 { TEB_SKIP_THREAD_ATTACH } else { 0 })
        | (if flags & THREAD_CREATE_FLAGS_SKIP_LOADER_INIT != 0 { TEB_SKIP_LOADER_INIT } else { 0 })
}

/// Every thread right, the access a creation that names none is granted.
pub use crate::nt_access::THREAD_ALL_ACCESS;
/// Generic rights and the thread rights each one means.
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;
const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const THREAD_TERMINATE: u32 = 0x0001;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;
const THREAD_ALERT: u32 = 0x0004;
const THREAD_GET_CONTEXT: u32 = 0x0008;
const THREAD_SET_CONTEXT: u32 = 0x0010;
const THREAD_SET_INFORMATION: u32 = 0x0020;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
const THREAD_RESUME: u32 = 0x1000;
/// Read, write, execute and all, in that order.
pub const THREAD_GENERIC_MAPPING: [u32; 4] = [
    READ_CONTROL | THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT,
    READ_CONTROL | THREAD_SET_LIMITED_INFORMATION | THREAD_SET_INFORMATION | THREAD_SET_CONTEXT
        | THREAD_SUSPEND_RESUME | THREAD_TERMINATE | THREAD_ALERT,
    READ_CONTROL | SYNCHRONIZE | THREAD_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_ALL_ACCESS,
];

/// The request a target process runs to create a thread for another
/// process's caller: the same start, parameter, flags and stack, made in the
/// target itself with every thread right, its handle handed back to the
/// kernel rather than written, no attributes, no attribute list.
/// # C: O(1)
pub const fn on_behalf(a: &Args) -> Args {
    Args { handle: 0, desired_access: THREAD_ALL_ACCESS, attributes: 0, process: CURRENT_PROCESS, attribute_list: 0, ..*a }
}

/// The pseudo handle of the calling process.
pub const CURRENT_PROCESS: u64 = u64::MAX;

/// Access the new thread's handle is granted: none asked for means every
/// right; generic rights become the thread rights they mean; a full query or
/// set right carries its limited form.
/// # C: O(1)
pub const fn granted_access(desired: u32) -> u32 {
    let mut access = if desired == 0 { THREAD_ALL_ACCESS } else { desired };
    let m = THREAD_GENERIC_MAPPING;
    if access & GENERIC_READ != 0 { access |= m[0]; }
    if access & GENERIC_WRITE != 0 { access |= m[1]; }
    if access & GENERIC_EXECUTE != 0 { access |= m[2]; }
    if access & GENERIC_ALL != 0 { access |= m[3]; }
    access &= !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
    if access & THREAD_QUERY_INFORMATION != 0 { access |= THREAD_QUERY_LIMITED_INFORMATION; }
    if access & THREAD_SET_INFORMATION != 0 { access |= THREAD_SET_LIMITED_INFORMATION; }
    access
}

/// The stack the new thread is given before normalisation: the larger of its
/// reservation and its commit, either of which may be zero.
/// # C: O(1)
pub const fn stack_request(a: &Args) -> u64 {
    if a.stack_reserve > a.stack_commit { a.stack_reserve } else { a.stack_commit }
}

/// Attribute-list layout: one address-sized total length, then 32-byte
/// records of attribute, size, value and return-length pointer.
pub const ATTRIBUTE_LIST_HEADER_BYTES: u64 = 8;
pub const ATTRIBUTE_BYTES: u64 = 32;
/// Thread-scoped output attribute: the new thread's client identifier.
pub const PS_ATTRIBUTE_CLIENT_ID: u64 = 0x0001_0003;
/// Thread-scoped output attribute: the new thread's environment block address.
pub const PS_ATTRIBUTE_TEB_ADDRESS: u64 = 0x0001_0004;
/// Thread-scoped input attribute: the new thread's group affinity.
pub const PS_ATTRIBUTE_GROUP_AFFINITY: u64 = 0x0003_000c;
/// Bytes of a client identifier: process then thread, each address-sized.
pub const CLIENT_ID_BYTES: u64 = 16;
/// Bytes of an environment block address.
pub const TEB_ADDRESS_BYTES: u64 = 8;

/// One attribute record, read from its four words.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Attribute { pub attribute: u64, pub size: u64, pub value: u64, pub return_length: u64 }

/// What creation does with one attribute. Attributes naming anything else
/// are not this service's to answer and are passed over.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AttributeAction {
    /// Copy `bytes` of the client identifier to `value`.
    ClientId { bytes: u64 },
    /// Copy `bytes` of the environment block address to `value`.
    TebAddress { bytes: u64 },
    /// Apply the group affinity at `value` to the new thread; a refusal
    /// terminates the thread and fails the creation.
    GroupAffinity,
    Ignore,
}

/// Records a list of `total_length` bytes carries. # C: O(1)
pub const fn attribute_count(total_length: u64) -> u64 {
    total_length.saturating_sub(ATTRIBUTE_LIST_HEADER_BYTES) / ATTRIBUTE_BYTES
}

/// Address of record `index` in the list at `list`. # C: O(1)
pub fn attribute_address(list: u64, index: u64) -> Option<u64> {
    list.checked_add(ATTRIBUTE_LIST_HEADER_BYTES)?.checked_add(index.checked_mul(ATTRIBUTE_BYTES)?)
}

/// The action one record asks for. An output copies no more than the record
/// sized and no more than the value holds. # C: O(1)
pub const fn attribute_action(a: Attribute) -> AttributeAction {
    const fn min(a: u64, b: u64) -> u64 { if a < b { a } else { b } }
    match a.attribute {
        PS_ATTRIBUTE_CLIENT_ID => AttributeAction::ClientId { bytes: min(a.size, CLIENT_ID_BYTES) },
        PS_ATTRIBUTE_TEB_ADDRESS => AttributeAction::TebAddress { bytes: min(a.size, TEB_ADDRESS_BYTES) },
        PS_ATTRIBUTE_GROUP_AFFINITY => AttributeAction::GroupAffinity,
        _ => AttributeAction::Ignore,
    }
}

/// Client identifier bytes: process identifier, then thread identifier.
/// # C: O(1)
pub fn client_id_bytes(process: u64, thread: u64) -> [u8; CLIENT_ID_BYTES as usize] {
    let mut out = [0u8; CLIENT_ID_BYTES as usize];
    out[..8].copy_from_slice(&process.to_le_bytes()); out[8..].copy_from_slice(&thread.to_le_bytes());
    out
}

#[cfg(test)]
#[path = "tests/nt_thread_create_args.rs"]
mod tests;
