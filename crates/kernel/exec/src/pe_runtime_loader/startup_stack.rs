//! Where the startup context sits on the initial thread's own stack.
//!
//! The runtime's thread-start path is entered with a pointer to the context
//! record in the first argument register. Before it resumes that context it
//! rounds the pointer down to a page, drops its own stack pointer a fixed
//! extent below that page, and zeroes the whole extent — running on it as its
//! stack while it does. The record therefore cannot live in a mapping of its
//! own: it belongs on the thread stack, far enough above the low end that the
//! scrubbed extent is entirely inside the same mapping.
//!
//! The reference derives the record's address from the stack base alone:
//! reserve a small gap below the base, align down, and step back one record.
//! The entry stack pointer is one machine word below the record. The record
//! resumes the runtime's thread-start routine on the stack pointer the gap
//! leaves, with the thread's entry and argument in the first two argument
//! registers. `thread_entry` is the one builder: the initial thread of a
//! process and every created thread enter through it.

use pe::nt_context::{self, CONTEXT_BYTES, RuntimeThreadStart, UserSelectors};

/// Bytes left free below the stack base before the record is placed.
pub const START_STACK_GAP: u64 = 0x28;
/// Extent the runtime scrubs below the page the record starts in, before it
/// has resumed the context. Every byte of it is written.
pub const START_SCRUB_BYTES: u64 = 0xf000;
/// Bytes the entry stack pointer sits below the record.
pub const START_RETURN_SLOT: u64 = 8;
/// Alignment the record is placed on.
const RECORD_ALIGN: u64 = 16;
const PAGE_MASK: u64 = hal::PAGE_SIZE_BYTES - 1;

/// Smallest thread stack that can carry a startup context. The record plus its
/// gap never spans more than two pages, and the scrub runs a fixed extent
/// below the lower of them.
pub const MIN_START_STACK_BYTES: u64 = START_SCRUB_BYTES + 2 * hal::PAGE_SIZE_BYTES;

/// A startup context placed on a thread stack.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct StartupStack {
    /// Address of the context record.
    pub context: u64,
    /// Stack pointer the thread is entered on.
    pub stack_pointer: u64,
    /// Lowest address the runtime writes before it resumes the context.
    pub scrub_floor: u64,
}

impl StartupStack {
    /// Bytes the record occupies, from its own address. # C: O(1)
    pub const fn context_bytes(&self) -> u64 { CONTEXT_BYTES as u64 }
}

/// Place the startup context on `[stack_base, stack_top)`, or refuse a stack
/// that cannot carry the extent the runtime writes before it resumes.
/// # C: O(1)
pub fn place(stack_base: u64, stack_top: u64) -> Option<StartupStack> {
    if stack_base >= stack_top { return None; }
    let cursor = stack_top.checked_sub(START_STACK_GAP)? & !(RECORD_ALIGN - 1);
    let context = cursor.checked_sub(CONTEXT_BYTES as u64)?;
    let stack_pointer = context.checked_sub(START_RETURN_SLOT)?;
    let scrub_floor = (context & !PAGE_MASK).checked_sub(START_SCRUB_BYTES)?;
    if scrub_floor < stack_base { return None; }
    Some(StartupStack { context, stack_pointer, scrub_floor })
}

/// The initial thread's record and where it goes: written into the stack's
/// own anonymous pages, never mapped over them, so the stack remains one
/// allocation from its base to its top.
#[derive(Debug, Eq, PartialEq)]
pub struct StartupRecord {
    /// Address of the record on the stack.
    pub context: u64,
    pub image: alloc::boxed::Box<[u8; CONTEXT_BYTES]>,
}

/// Where a new thread enters user mode and the record it enters with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThreadEntry {
    /// The runtime's initialization thunk.
    pub pc: u64,
    /// One machine word below the record.
    pub stack_pointer: u64,
    /// Address of the record, passed in the first argument register.
    pub context: u64,
    /// The record the caller writes at `context` before the thread runs. On
    /// the heap: callers run on kernel stacks deep in the service dispatcher,
    /// where a record carried by value costs its size in every frame it passes.
    pub image: alloc::boxed::Box<[u8; CONTEXT_BYTES]>,
}

/// Build the entry of a thread that runs `entry(argument)` on the stack
/// `[stack_base, stack_top)`, `stack_top` being the stack base its TEB names.
/// The thread enters the runtime's initialization thunk; the record resumes
/// the runtime's thread-start routine, which calls `entry` and exits the
/// thread with its result. Refuses a stack that cannot carry the scrubbed
/// extent or a record allocation that fails. # C: O(CONTEXT_BYTES)
pub fn thread_entry(runtime: RuntimeThreadStart, entry: u64, argument: u64, stack_base: u64, stack_top: u64,
    selectors: UserSelectors) -> Option<ThreadEntry> {
    let placed = place(stack_base, stack_top)?;
    let resume_sp = stack_top.checked_sub(START_STACK_GAP)?;
    let mut image: alloc::boxed::Box<[u8; CONTEXT_BYTES]> = alloc::vec![0u8; CONTEXT_BYTES].into_boxed_slice().try_into().ok()?;
    nt_context::write_startup_context(&mut image, runtime.start_routine, entry, argument, resume_sp, selectors);
    Some(ThreadEntry { pc: runtime.init_thunk, stack_pointer: placed.stack_pointer, context: placed.context, image })
}

#[cfg(test)]
#[path = "startup_stack/tests.rs"]
mod tests;
