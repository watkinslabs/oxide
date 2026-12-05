// A thread's context as `NtGetContextThread` reports it and
// `NtSetContextThread` changes it: the groups the caller's `ContextFlags`
// names, read from or written into the register set the thread will resume
// with. Pure over a plain register record so the group rules are tested
// without a CPU; the shim decides which frame that record is.

use super::CONTEXT_BYTES;
use super::context::{x64_context, x64_write_floating, X64Registers, X64_FLT_SAVE_BYTES};
use pe::nt_context::{CTX_FLAGS, CTX_FLT_SAVE, CTX_MXCSR, CTX_RIP, CTX_SEG_CS, CTX_SEG_SS, CTX_EFLAGS};

/// `CONTEXT_AMD64`: the architecture tag every group flag carries.
pub const CONTEXT_AMD64: u32 = 0x0010_0000;
/// `SegSs`, `Rsp`, `SegCs`, `Rip`, `EFlags`.
pub const CONTEXT_CONTROL: u32 = 0x0001;
/// `Rax`..`R15` except `Rsp`.
pub const CONTEXT_INTEGER: u32 = 0x0002;
/// `SegDs`, `SegEs`, `SegFs`, `SegGs`.
pub const CONTEXT_SEGMENTS: u32 = 0x0004;
/// `FltSave` and `MxCsr`.
pub const CONTEXT_FLOATING_POINT: u32 = 0x0008;

/// `Rax`..`R15` offsets, in `X64Registers` general order.
const GENERAL: [usize; 16] = [0x78, 0x80, 0x88, 0x90, 0x98, 0xa0, 0xa8, 0xb0, 0xb8, 0xc0, 0xc8, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0];
/// Index of `Rsp` in `GENERAL`: a control register, not an integer one.
const RSP_INDEX: usize = 4;
/// `SegDs` through `SegGs`.
const DATA_SEGMENTS: core::ops::Range<usize> = 0x3a..0x42;

fn read_u64(bytes: &[u8; CONTEXT_BYTES], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// The groups the caller asked for that this record can carry. `floating`
/// is false when the thread's FPU image is not reachable from where the
/// record is read; that group is then left out rather than reported stale.
/// # C: O(1)
pub fn served_groups(context_flags: u32, floating: bool) -> u32 {
    let mut groups = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS;
    if floating { groups |= CONTEXT_FLOATING_POINT; }
    context_flags & groups
}

/// Fill the requested groups of `out` from `regs` and `floating`, leaving
/// every other byte as the caller passed it, and set `ContextFlags` to the
/// architecture tag plus the groups filled (`NtGetContextThread`).
/// # C: O(1)
pub fn x64_get_context(out: &mut [u8; CONTEXT_BYTES], regs: &X64Registers,
    floating: Option<&[u8; X64_FLT_SAVE_BYTES]>, user_ds: u16) {
    let requested = u32::from_le_bytes(out[CTX_FLAGS..CTX_FLAGS + 4].try_into().unwrap());
    let groups = served_groups(requested, floating.is_some());
    let mut full = x64_context(regs, user_ds);
    if let Some(image) = floating { x64_write_floating(&mut full, image); }
    if groups & CONTEXT_CONTROL != 0 {
        for (offset, len) in [(CTX_SEG_CS, 2), (CTX_SEG_SS, 2), (CTX_EFLAGS, 4), (GENERAL[RSP_INDEX], 8), (CTX_RIP, 8)] {
            out[offset..offset + len].copy_from_slice(&full[offset..offset + len]);
        }
    }
    if groups & CONTEXT_INTEGER != 0 {
        for (index, offset) in GENERAL.iter().copied().enumerate() {
            if index != RSP_INDEX { out[offset..offset + 8].copy_from_slice(&full[offset..offset + 8]); }
        }
    }
    if groups & CONTEXT_SEGMENTS != 0 { out[DATA_SEGMENTS].copy_from_slice(&full[DATA_SEGMENTS]); }
    if groups & CONTEXT_FLOATING_POINT != 0 {
        out[CTX_MXCSR..CTX_MXCSR + 4].copy_from_slice(&full[CTX_MXCSR..CTX_MXCSR + 4]);
        let image = CTX_FLT_SAVE..CTX_FLT_SAVE + X64_FLT_SAVE_BYTES;
        out[image.clone()].copy_from_slice(&full[image]);
    }
    out[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&(CONTEXT_AMD64 | groups).to_le_bytes());
}

/// What a set produced: the registers to resume with and, when the
/// floating-point group was named, the image to install.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Applied { pub regs: X64Registers, pub floating: Option<[u8; X64_FLT_SAVE_BYTES]> }

/// Apply the groups `context` names to `regs` (`NtSetContextThread`). The
/// selectors are not taken: a user thread resumes with the user selectors
/// whatever the record says, and the shim sanitises `EFlags` the way a
/// signal return does. # C: O(1)
pub fn x64_apply_context(context: &[u8; CONTEXT_BYTES], regs: &X64Registers) -> Applied {
    let flags = u32::from_le_bytes(context[CTX_FLAGS..CTX_FLAGS + 4].try_into().unwrap());
    let mut next = *regs;
    let mut general = [regs.rax, regs.rcx, regs.rdx, regs.rbx, regs.rsp, regs.rbp, regs.rsi, regs.rdi,
        regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15];
    if flags & CONTEXT_INTEGER != 0 {
        for (index, offset) in GENERAL.iter().copied().enumerate() {
            if index != RSP_INDEX { general[index] = read_u64(context, offset); }
        }
    }
    if flags & CONTEXT_CONTROL != 0 {
        general[RSP_INDEX] = read_u64(context, GENERAL[RSP_INDEX]);
        next.rip = read_u64(context, CTX_RIP);
        next.rflags = u64::from(u32::from_le_bytes(context[CTX_EFLAGS..CTX_EFLAGS + 4].try_into().unwrap()));
    }
    [next.rax, next.rcx, next.rdx, next.rbx, next.rsp, next.rbp, next.rsi, next.rdi,
        next.r8, next.r9, next.r10, next.r11, next.r12, next.r13, next.r14, next.r15] = general;
    let floating = (flags & CONTEXT_FLOATING_POINT != 0).then(|| {
        let mut image = [0u8; X64_FLT_SAVE_BYTES];
        image.copy_from_slice(&context[CTX_FLT_SAVE..CTX_FLT_SAVE + X64_FLT_SAVE_BYTES]);
        image
    });
    Applied { regs: next, floating }
}

/// Who reads or writes a thread's resume registers for a caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Owner {
    /// The caller itself, in its own system service.
    Caller,
    /// Stopped in a debug event: the saved frame is quiescent until continued.
    Stopped,
    /// Any other thread runs the operation on itself as system work.
    Target,
}

/// The owner for a target that is (`is_caller`) the caller, or is
/// (`debug_stopped`) held in a debug event. # C: O(1)
pub const fn owner(is_caller: bool, debug_stopped: bool) -> Owner {
    if is_caller { Owner::Caller } else if debug_stopped { Owner::Stopped } else { Owner::Target }
}

#[cfg(test)]
#[path = "thread_context/tests.rs"]
mod tests;
