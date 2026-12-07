//! User-stack image of one native x86-64 user APC: the return address into
//! the APC continuation, the Windows shadow space, and the interrupted
//! register image the continuation restores (`pe::nt_stub` owns its offsets).
//! Ungated so the frame and the continuation are checked against each other.

use pe::nt_stub::{X64_APC_RESTORE, X64_APC_RIP, X64_APC_RSP};

/// Bytes the image occupies below the interrupted stack pointer.
pub(crate) const FRAME_BYTES: u64 = 0xc0;
/// Image offset of the first restored slot, after the return address the
/// routine's `ret` pops.
const RETURN_SLOT: usize = 8;
const IMAGE_BYTES: usize = RETURN_SLOT + X64_APC_RSP as usize + 8;

/// Routine entry RSP below `rsp`: 16-byte aligned minus the return address,
/// as after a `call`. # C: O(1)
pub(crate) fn callback_rsp(rsp: u64) -> Option<u64> { rsp.checked_sub(FRAME_BYTES).map(|value| (value & !0xf) | 8) }

/// The image written at the callback RSP. `saved` follows
/// `X64_APC_RESTORE`'s register order (rax first). # C: O(1)
pub(crate) fn image(continuation: u64, saved: [u64; 14], rip: u64, rsp: u64) -> [u8; IMAGE_BYTES] {
    let mut out = [0u8; IMAGE_BYTES];
    let mut put = |offset: usize, value: u64| out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    put(0, continuation);
    for ((_, offset), value) in X64_APC_RESTORE.iter().zip(saved) { put(RETURN_SLOT + *offset as usize, value); }
    put(RETURN_SLOT + X64_APC_RIP as usize, rip);
    put(RETURN_SLOT + X64_APC_RSP as usize, rsp);
    out
}

#[cfg(test)]
#[path = "tests/nt_apc_frame.rs"]
mod tests;
