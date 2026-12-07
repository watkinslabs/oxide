//! Versioned native thread factory ABI (`31n§2`).

pub const INFO_CLASS: u64 = 1006;
pub const VERSION: u64 = 3;
pub const REGISTER: u64 = 0;
pub const PREPARE: u64 = 1;
pub const READY: u64 = 2;
pub const PUBLISH: u64 = 3;
pub const ENTER: u64 = 4;
pub const RETURN: u64 = 5;
pub const RELEASE: u64 = 6;
/// Create a system thread: a1 = handle output, a3 = native start, a4 =
/// parameter, a5 = desired access (`31n§2`).
pub const CREATE_SYSTEM: u64 = 7;
/// The process's initial thread leaves its native start for the runtime's
/// initialization thunk: a1 = thunk, a3 = stack pointer, a4 = startup
/// record. The thread resumes there through the kernel, which ends its
/// native start; a suspended thread stops before the thunk's first
/// instruction with the record as its context (`31n§2`).
pub const START: u64 = 8;
pub const SUCCESS: u64 = 0;
pub const INVALID: u64 = 0xc000_000d;
pub const NO_MEMORY: u64 = 0xc000_0017;
pub const NOT_READY: u64 = 0xc000_00a3;
/// ENTER's answer to a system thread: run the native start now. Above every
/// 32-bit status, so a later RETURN to the same point is distinguishable.
pub const ENTERED_NATIVE: u64 = 1 << 32;
/// Exit status of a system thread whose start routine returned.
pub const SYSTEM_RETURN_STATUS: u32 = 1;

/// PREPARE's answer. `native_start` is nonzero only for a system thread,
/// which runs that routine with `native_parameter` instead of entering PE.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Prepared { pub teb: u64, pub peb: u64, pub native_start: u64, pub native_parameter: u64 }

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct FactoryRequest { pub creator: u64, pub generation: u64 }
