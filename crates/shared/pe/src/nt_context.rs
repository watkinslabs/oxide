//! The AMD64 `CONTEXT` record: field offsets and the startup image.
//!
//! The record is user ABI. One owner here, so the exception dispatcher's frame
//! and the initial thread's startup context cannot drift apart.
//!
//! The startup image is what every new thread hands the runtime's
//! initialization thunk: a context whose resume point is the runtime's
//! thread-start routine, carrying the thread's entry and argument. The thunk
//! runs the loader's process or thread initialization in user mode, then
//! resumes on the context; the thread-start routine calls the entry and exits
//! the thread with its return value.

/// `sizeof(CONTEXT)` on this architecture.
pub const CONTEXT_BYTES: usize = 0x4d0;

pub const CTX_P1_HOME: usize = 0x00;
pub const CTX_P2_HOME: usize = 0x08;
pub const CTX_MXCSR: usize = 0x34;
pub const CTX_FLAGS: usize = 0x30;
pub const CTX_SEG_CS: usize = 0x38;
pub const CTX_SEG_DS: usize = 0x3a;
pub const CTX_SEG_ES: usize = 0x3c;
pub const CTX_SEG_FS: usize = 0x3e;
pub const CTX_SEG_GS: usize = 0x40;
pub const CTX_SEG_SS: usize = 0x42;
pub const CTX_EFLAGS: usize = 0x44;
pub const CTX_RAX: usize = 0x78;
pub const CTX_RCX: usize = 0x80;
pub const CTX_RDX: usize = 0x88;
pub const CTX_RSP: usize = 0x98;
pub const CTX_RIP: usize = 0xf8;
pub const CTX_FLT_SAVE: usize = 0x100;
/// The legacy `FXSAVE` image occupies `CONTEXT.FltSave`.
pub const FLT_SAVE_BYTES: usize = 512;
/// `MXCSR` within the `FXSAVE` image.
pub const FXSAVE_MXCSR: usize = 0x18;
/// x87 control word within the `FXSAVE` image.
pub const FXSAVE_FCW: usize = 0x00;

/// `CONTEXT_AMD64` plus control, integer, segment and floating-point
/// components. Debug registers are not advertised, so a consumer never reads
/// them out of an uninitialised record.
pub const CONTEXT_FULL: u32 = 0x0010_0000 | 0x1 | 0x2 | 0x4 | 0x8;

/// The ring-3 selector pair a resumed context runs on. The numbers are not
/// this crate's to invent: a `CONTEXT` is a return frame, and the values the
/// kernel's own trap and capture paths publish are the only ones its resume
/// path accepts. A second hardcoded pair here made the very first resume of a
/// new process fail its selector check.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct UserSelectors { pub cs: u16, pub ss: u16 }
/// A new thread's flags: interrupts enabled, nothing else. The always-set
/// bit 1 is the resume path's to supply, as it supplies every
/// kernel-owned flag bit (`EFlags` 0x200 is what a new thread reports).
pub const EFLAGS_INIT: u64 = 0x0000_0200;
/// Reset `MXCSR`: every exception masked, round to nearest.
pub const MXCSR_INIT: u32 = 0x1f80;
/// Startup x87 control word: every exception masked, round to nearest,
/// 53-bit precision. A zero word would unmask every x87 exception once the
/// record's floating-point image is restored.
pub const FCW_INIT: u16 = 0x027f;

/// The runtime module's two thread-start entries, recorded per process when
/// the module is mapped. Every thread of the process enters `init_thunk` with
/// a startup context whose resume point is `start_routine`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RuntimeThreadStart { pub init_thunk: u64, pub start_routine: u64 }

/// The startup context a new thread resumes once the initialization thunk has
/// run: `start_routine` called with the thread's `entry` and `argument` in the
/// first two argument registers, on `stack_pointer`, running on the caller's
/// ring-3 selectors. Written in place: the record is never built in, or
/// returned through, a kernel stack frame.
/// # C: O(CONTEXT_BYTES)
pub fn write_startup_context(context: &mut [u8; CONTEXT_BYTES], start_routine: u64, entry: u64, argument: u64,
    stack_pointer: u64, selectors: UserSelectors) {
    context.fill(0);
    let context = &mut context[..];
    put32(context, CTX_FLAGS, CONTEXT_FULL);
    put32(context, CTX_MXCSR, MXCSR_INIT);
    put32(context, CTX_FLT_SAVE + FXSAVE_MXCSR, MXCSR_INIT);
    put16(context, CTX_FLT_SAVE + FXSAVE_FCW, FCW_INIT);
    put16(context, CTX_SEG_CS, selectors.cs);
    put16(context, CTX_SEG_SS, selectors.ss);
    put16(context, CTX_SEG_DS, selectors.ss);
    put16(context, CTX_SEG_ES, selectors.ss);
    put16(context, CTX_SEG_FS, 0);
    put16(context, CTX_SEG_GS, 0);
    put32(context, CTX_EFLAGS, EFLAGS_INIT as u32);
    // The thunk may rewrite the entry in the first argument register before
    // it resumes; the thread-start routine reads both registers.
    put64(context, CTX_RCX, entry);
    put64(context, CTX_RDX, argument);
    put64(context, CTX_RSP, stack_pointer);
    put64(context, CTX_RIP, start_routine);
}

fn put16(bytes: &mut [u8], at: usize, value: u16) { bytes[at..at + 2].copy_from_slice(&value.to_le_bytes()); }
fn put32(bytes: &mut [u8], at: usize, value: u32) { bytes[at..at + 4].copy_from_slice(&value.to_le_bytes()); }
fn put64(bytes: &mut [u8], at: usize, value: u64) { bytes[at..at + 8].copy_from_slice(&value.to_le_bytes()); }

#[cfg(test)]
#[path = "nt_context/tests.rs"]
mod tests;
