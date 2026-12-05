//! Fixed process and thread information records (64-bit layouts).

/// `ExitStatus` of a process or thread that has not exited.
pub const STILL_ACTIVE: u32 = 0x0000_0103;
/// Execution-option bits a native 64-bit process reports: data execution is
/// prevented, thunk emulation is off, and neither can change.
pub const EXECUTE_OPTION_DISABLE: u32 = 0x1;
pub const EXECUTE_OPTION_DISABLE_THUNK_EMULATION: u32 = 0x4;
pub const EXECUTE_OPTION_PERMANENT: u32 = 0x8;
pub const NATIVE_EXECUTE_FLAGS: u32 = EXECUTE_OPTION_DISABLE | EXECUTE_OPTION_DISABLE_THUNK_EMULATION | EXECUTE_OPTION_PERMANENT;
/// A process created without a debug object inherits debugging to its children.
pub const DEBUG_INHERIT: u32 = 1;
/// Session every token this kernel builds carries.
pub const SESSION_ID: u32 = syscall::nt_exec::INTERACTIVE_SESSION;
/// Process quota defaults: pools and pagefile unlimited, a 50-page minimum
/// and a 345-page maximum working set, and no time limit.
pub const QUOTA_UNLIMITED: u64 = u64::MAX;
pub const QUOTA_MIN_WORKING_SET: u64 = 204_800;
pub const QUOTA_MAX_WORKING_SET: u64 = 1_413_120;
pub const QUOTA_NO_TIME_LIMIT: i64 = -1;
/// Wire values of `PROCESS_PRIORITY_CLASS.PriorityClass`.
pub const PRIORITY_CLASS_IDLE: u8 = 1;
pub const PRIORITY_CLASS_NORMAL: u8 = 2;
pub const PRIORITY_CLASS_HIGH: u8 = 3;
pub const PRIORITY_CLASS_REALTIME: u8 = 4;
pub const PRIORITY_CLASS_BELOW_NORMAL: u8 = 5;
pub const PRIORITY_CLASS_ABOVE_NORMAL: u8 = 6;

fn put(out: &mut [u8], at: usize, bytes: &[u8]) { out[at..at + bytes.len()].copy_from_slice(bytes); }

/// `PROCESS_BASIC_INFORMATION`. # C: O(1)
pub fn process_basic(exit_status: u32, peb: u64, affinity: u64, base_priority: i32, pid: u64, parent: u64) -> [u8; 48] {
    let mut out = [0u8; 48];
    put(&mut out, 0, &exit_status.to_le_bytes());
    put(&mut out, 8, &peb.to_le_bytes());
    put(&mut out, 16, &affinity.to_le_bytes());
    put(&mut out, 24, &base_priority.to_le_bytes());
    put(&mut out, 32, &pid.to_le_bytes());
    put(&mut out, 40, &parent.to_le_bytes());
    out
}

/// `QUOTA_LIMITS` with the process defaults. # C: O(1)
pub fn quota_limits() -> [u8; 48] {
    let mut out = [0u8; 48];
    put(&mut out, 0, &QUOTA_UNLIMITED.to_le_bytes());
    put(&mut out, 8, &QUOTA_UNLIMITED.to_le_bytes());
    put(&mut out, 16, &QUOTA_MIN_WORKING_SET.to_le_bytes());
    put(&mut out, 24, &QUOTA_MAX_WORKING_SET.to_le_bytes());
    put(&mut out, 32, &QUOTA_UNLIMITED.to_le_bytes());
    put(&mut out, 40, &QUOTA_NO_TIME_LIMIT.to_le_bytes());
    out
}

/// I/O operation and byte counts of one process.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Io { pub reads: u64, pub writes: u64, pub read_bytes: u64, pub write_bytes: u64 }

/// `IO_COUNTERS`; this kernel accounts no "other" operation class. # C: O(1)
pub fn io_counters(io: Io) -> [u8; 48] {
    let mut out = [0u8; 48];
    put(&mut out, 0, &io.reads.to_le_bytes());
    put(&mut out, 8, &io.writes.to_le_bytes());
    put(&mut out, 24, &io.read_bytes.to_le_bytes());
    put(&mut out, 32, &io.write_bytes.to_le_bytes());
    out
}

/// `KERNEL_USER_TIMES`, every field in 100 ns units. # C: O(1)
pub fn times(create: u64, exit: u64, kernel: u64, user: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    put(&mut out, 0, &create.to_le_bytes());
    put(&mut out, 8, &exit.to_le_bytes());
    put(&mut out, 16, &kernel.to_le_bytes());
    put(&mut out, 24, &user.to_le_bytes());
    out
}

/// CPU time in nanoseconds to 100 ns units. # C: O(1)
pub const fn ticks_100ns(ns: u64) -> u64 { ns / 100 }

/// `PROCESS_CYCLE_TIME_INFORMATION` from consumed CPU time at the cycle
/// counter's frequency. # C: O(1)
pub fn cycle_time(cpu_ns: u64, counter_hz: u64) -> [u8; 16] {
    let cycles = (cpu_ns as u128 * counter_hz as u128 / 1_000_000_000) as u64;
    let mut out = [0u8; 16];
    put(&mut out, 0, &cycles.to_le_bytes());
    out
}

/// `PROCESS_PRIORITY_CLASS`. # C: O(1)
pub fn priority_class(foreground: bool, class: u8) -> [u8; 2] { [foreground as u8, class] }

/// Derive one process's pointer-obfuscation cookie from a kernel-wide secret
/// and the process's randomized block address; stable for the process's life
/// and never zero. # C: O(1)
pub fn cookie(seed: u64, peb: u64) -> u32 {
    let mut mixed = seed ^ peb.rotate_left(17);
    mixed = mixed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    mixed ^= mixed >> 32;
    let value = mixed as u32;
    if value == 0 { 1 } else { value }
}

/// `THREAD_BASIC_INFORMATION`. # C: O(1)
pub fn thread_basic(exit_status: u32, teb: u64, pid: u64, tid: u64, affinity: u64, priority: i32, base: i32) -> [u8; 48] {
    let mut out = [0u8; 48];
    put(&mut out, 0, &exit_status.to_le_bytes());
    put(&mut out, 8, &teb.to_le_bytes());
    put(&mut out, 16, &pid.to_le_bytes());
    put(&mut out, 24, &tid.to_le_bytes());
    put(&mut out, 32, &affinity.to_le_bytes());
    put(&mut out, 40, &priority.to_le_bytes());
    put(&mut out, 44, &base.to_le_bytes());
    out
}

/// `GROUP_AFFINITY` in group 0. # C: O(1)
pub fn group_affinity(mask: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    put(&mut out, 0, &mask.to_le_bytes());
    out
}

/// A `UNICODE_STRING` header whose text follows it at `text`. # C: O(1)
pub fn unicode_header(length: u16, maximum: u16, text: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    put(&mut out, 0, &length.to_le_bytes());
    put(&mut out, 2, &maximum.to_le_bytes());
    put(&mut out, 8, &text.to_le_bytes());
    out
}

/// UTF-16 little-endian bytes of `text`. # C: O(n)
pub fn utf16_bytes(text: &str) -> alloc::vec::Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
