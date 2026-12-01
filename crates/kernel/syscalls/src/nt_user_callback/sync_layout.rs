//! User-stack images for synchronous callbacks (`31fd§3`): where the kernel
//! writes the entry frame below the interrupted SP, and the bytes it writes.
//! Pure: the live entry copies `image` to `usp`/`payload_at` and sets the
//! entry registers.
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Arch {
    // A kernel build constructs only its own arch; hosted tests build both.
    #[cfg_attr(not(any(test, target_arch = "x86_64")), allow(dead_code))]
    X86_64,
    #[cfg_attr(not(any(test, target_arch = "aarch64")), allow(dead_code))]
    Aarch64,
}

/// Interrupted user context the dispatcher frame records (its machine frame).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Interrupted { pub pc: u64, pub sp: u64, pub lr: u64 }

/// One image to copy to user memory: `bytes` at `at`, entry SP `usp`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Image { pub usp: u64, pub at: u64, pub bytes: Vec<u8> }

const X86_HEADER: u64 = 0x58;
const X86_ARGS: usize = 0x20;
const X86_LEN: usize = 0x28;
const X86_ID: usize = 0x2c;
const X86_RIP: usize = 0x30;
const X86_RSP: usize = 0x48;
const ARM_HEADER: u64 = 0x30;
const ARM_ARGS: usize = 0x00;
const ARM_LEN: usize = 0x08;
const ARM_ID: usize = 0x0c;
const ARM_LR: usize = 0x18;
const ARM_SP: usize = 0x20;
const ARM_PC: usize = 0x28;
/// Bytes below the interrupted SP a routine entry never writes (`31fd§3`).
const ROUTINE_GAP: u64 = 128;
/// x86-64 routine frame: return slot plus the 32-byte shadow space.
const X86_ROUTINE_FRAME: u64 = 40;
const ALIGN: u64 = 16;

fn put(bytes: &mut [u8], at: usize, value: &[u8]) { bytes[at..at + value.len()].copy_from_slice(value); }

/// Where `dispatcher` places `len` argument bytes for SP `sp`. # C: O(1)
pub(crate) fn dispatcher_data(arch: Arch, sp: u64, len: usize) -> Option<u64> {
    let (header, slack) = match arch { Arch::X86_64 => (X86_HEADER, 0), Arch::Aarch64 => (ARM_HEADER, ALIGN) };
    Some((sp.checked_sub(header + len as u64 + slack)? & !(ALIGN - 1)) + header)
}

/// Where `routine` places `len` payload bytes for SP `sp`. # C: O(1)
pub(crate) fn routine_data(sp: u64, len: usize) -> Option<u64> {
    Some(sp.checked_sub(ROUTINE_GAP + len as u64)? & !(ALIGN - 1))
}

/// `KiUserCallbackDispatcher` frame with `args` copied after the header.
/// `None` when the image would wrap below zero. # C: O(len)
pub(crate) fn dispatcher(arch: Arch, from: Interrupted, id: u32, args: &[u8]) -> Option<Image> {
    let len = u32::try_from(args.len()).ok()?;
    let header = match arch { Arch::X86_64 => X86_HEADER, Arch::Aarch64 => ARM_HEADER };
    let usp = dispatcher_data(arch, from.sp, args.len())? - header;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(header as usize + args.len()).ok()?;
    bytes.resize(header as usize + args.len(), 0);
    let data = usp + header;
    match arch {
        Arch::X86_64 => {
            put(&mut bytes, X86_ARGS, &data.to_le_bytes());
            put(&mut bytes, X86_LEN, &len.to_le_bytes());
            put(&mut bytes, X86_ID, &id.to_le_bytes());
            put(&mut bytes, X86_RIP, &from.pc.to_le_bytes());
            put(&mut bytes, X86_RSP, &from.sp.to_le_bytes());
        }
        Arch::Aarch64 => {
            put(&mut bytes, ARM_ARGS, &data.to_le_bytes());
            put(&mut bytes, ARM_LEN, &len.to_le_bytes());
            put(&mut bytes, ARM_ID, &id.to_le_bytes());
            put(&mut bytes, ARM_LR, &from.lr.to_le_bytes());
            put(&mut bytes, ARM_SP, &from.sp.to_le_bytes());
            put(&mut bytes, ARM_PC, &from.pc.to_le_bytes());
        }
    }
    put(&mut bytes, header as usize, args);
    Some(Image { usp, at: usp, bytes })
}

/// `Routine` frame: `payload` at 16-aligned `p` below the 128-byte gap; on
/// x86-64 the return slot and shadow space sit directly below `p`. Returns
/// the image and the payload address. # C: O(len)
pub(crate) fn routine(arch: Arch, sp: u64, return_leg: u64, payload: &[u8]) -> Option<(Image, u64)> {
    let p = routine_data(sp, payload.len())?;
    let (usp, prefix) = match arch {
        Arch::X86_64 => (p.checked_sub(X86_ROUTINE_FRAME)?, X86_ROUTINE_FRAME as usize),
        Arch::Aarch64 => (p, 0),
    };
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(prefix + payload.len()).ok()?;
    bytes.resize(prefix + payload.len(), 0);
    if arch == Arch::X86_64 { put(&mut bytes, 0, &return_leg.to_le_bytes()); }
    put(&mut bytes, prefix, payload);
    Some((Image { usp, at: usp, bytes }, p))
}

#[cfg(test)]
#[path = "tests/sync_layout.rs"]
mod tests;
