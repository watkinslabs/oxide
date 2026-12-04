//! Unix-side user-mode callback ABI (`31fd§7`): a Unix library's
//! `KeUserModeCallback` enters the process's callback dispatcher on the
//! calling thread through the synchronous callback owner.
//!
//! Private `NtQueryVirtualMemory` class: a0 = callback id, a1 = argument
//! block, a2 = class, a3 = its length, a4 = `void **` reply pointer output,
//! a5 = `ULONG *` reply length output. Answers the callback's status.

pub const INFO_CLASS: u64 = 1009;
/// Largest argument block one callback copies onto the user stack.
pub const MAX_ARGS: u64 = 1 << 20;
pub const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub const STATUS_STACK_OVERFLOW: u64 = 0xc000_00fd;
pub const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
