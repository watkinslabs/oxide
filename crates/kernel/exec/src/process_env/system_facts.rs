//! System facts the kernel publishes in every new PEB before the image runs:
//! the reported OS version, the critical-section timeout and the heap
//! defaults. Present in a suspended child that has executed nothing, unlike
//! the loader state (`LoaderOwner`), which the runtime builds itself.

/// PEB field offsets (x86-64).
const CRITICAL_SECTION_TIMEOUT_OFF: usize = 0xc0;
const HEAP_SEGMENT_RESERVE_OFF: usize = 0xc8;
const HEAP_SEGMENT_COMMIT_OFF: usize = 0xd0;
const HEAP_DECOMMIT_TOTAL_FREE_OFF: usize = 0xd8;
const HEAP_DECOMMIT_FREE_BLOCK_OFF: usize = 0xe0;
const OS_MAJOR_OFF: usize = 0x118;
const OS_MINOR_OFF: usize = 0x11c;
const OS_BUILD_OFF: usize = 0x120;
const OS_PLATFORM_OFF: usize = 0x124;

/// Windows 10 22H2, the version the runtime itself reports by default.
pub const OS_MAJOR: u32 = 10;
pub const OS_MINOR: u32 = 0;
pub const OS_BUILD: u32 = 19045;
/// `VER_PLATFORM_WIN32_NT`.
pub const OS_PLATFORM_NT: u32 = 2;
/// Thirty days, as a relative (negative) 100 ns interval.
pub const CRITICAL_SECTION_TIMEOUT: i64 = -(30 * 24 * 60 * 60 * 10_000_000);
pub const HEAP_SEGMENT_RESERVE: u64 = 0x10_0000;
pub const HEAP_SEGMENT_COMMIT: u64 = 0x1_0000;
pub const HEAP_DECOMMIT_TOTAL_FREE: u64 = 0x1_0000;
pub const HEAP_DECOMMIT_FREE_BLOCK: u64 = 0x1000;

/// Write the facts into `peb`, the PEB's own bytes.
/// # C: O(1)
pub fn write(peb: &mut [u8]) {
    let mut put = |at: usize, bytes: &[u8]| peb[at..at + bytes.len()].copy_from_slice(bytes);
    put(CRITICAL_SECTION_TIMEOUT_OFF, &CRITICAL_SECTION_TIMEOUT.to_le_bytes());
    put(HEAP_SEGMENT_RESERVE_OFF, &HEAP_SEGMENT_RESERVE.to_le_bytes());
    put(HEAP_SEGMENT_COMMIT_OFF, &HEAP_SEGMENT_COMMIT.to_le_bytes());
    put(HEAP_DECOMMIT_TOTAL_FREE_OFF, &HEAP_DECOMMIT_TOTAL_FREE.to_le_bytes());
    put(HEAP_DECOMMIT_FREE_BLOCK_OFF, &HEAP_DECOMMIT_FREE_BLOCK.to_le_bytes());
    put(OS_MAJOR_OFF, &OS_MAJOR.to_le_bytes());
    put(OS_MINOR_OFF, &OS_MINOR.to_le_bytes());
    put(OS_BUILD_OFF, &OS_BUILD.to_le_bytes());
    put(OS_PLATFORM_OFF, &OS_PLATFORM_NT.to_le_bytes());
}
