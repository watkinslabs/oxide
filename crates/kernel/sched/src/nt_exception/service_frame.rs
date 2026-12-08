// The user context of a thread inside an NT system service.
//
// A Windows runtime enters a service through the support region's dispatcher
// stub (`pe::nt_stub::encode_x64_wine_dispatcher_stub`), so the trap frame of
// a thread in a service describes the stub, not its caller. The thread's
// context is the caller's, as a native trap frame reports it: the return
// address and stack pointer of the caller's `call`, and its nonvolatile
// registers out of the stub's saved area. A context set while the thread is
// in the service is held here, keyed by the stub frame it was set against:
// the stub frame stays intact so an interrupted service re-enters through its
// own `syscall` and completes, and the completed service returns straight to
// the new context with its status in `Rax`. The new `Rip` is never rewound.

use super::context::X64Registers;
use core::sync::atomic::{AtomicBool, Ordering};
use pe::nt_stub::{X64_WINE_DISPATCHER_ARG0, X64_WINE_DISPATCHER_CALLER_RIP, X64_WINE_DISPATCHER_FRAME_BYTES,
    X64_WINE_DISPATCHER_RETURN, X64_WINE_DISPATCHER_SAVED, X64_WINE_DISPATCHER_SAVED_ORDER};
use sync::{Spinlock, TaskList as TaskListClass};

/// The stub frame bytes, read from the service-time stack pointer.
pub type StubFrame = [u8; X64_WINE_DISPATCHER_FRAME_BYTES];
/// Length of the `syscall` instruction a restart rewinds over.
const SYSCALL_BYTES: u64 = 2;
/// x86-64 register encoding numbers of the registers the stub saves.
const REG_RBX: u8 = 3;
const REG_RBP: u8 = 5;
const REG_RSI: u8 = 6;
const REG_RDI: u8 = 7;
const REG_R12: u8 = 12;
const REG_R13: u8 = 13;
const REG_R14: u8 = 14;
const REG_R15: u8 = 15;

/// Where a resume frame stands relative to the dispatcher stub at
/// `dispatcher`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Position {
    /// Not in a service through the stub: the frame is the context.
    Outside,
    /// At the stub's `syscall`, entering or re-entering (restarted) a service.
    Entering,
    /// Just past the `syscall`: in the service, or returned from it.
    Returned,
}

/// # C: O(1)
pub const fn position(rip: u64, dispatcher: u64) -> Position {
    let ret = dispatcher.wrapping_add(X64_WINE_DISPATCHER_RETURN);
    if rip == ret { Position::Returned }
    else if rip == ret.wrapping_sub(SYSCALL_BYTES) { Position::Entering }
    else { Position::Outside }
}

fn slot(stub: &StubFrame, offset: usize) -> u64 { u64::from_le_bytes(stub[offset..offset + 8].try_into().unwrap()) }

/// The caller's context of a thread whose resume `frame` is in a service,
/// `stub` the stub frame at `frame.rsp`. The nonvolatiles, `Rip` and `Rsp`
/// are the caller's own; `Rcx` is the first argument the caller passed (the
/// `syscall` clobbered the live one); `Rax` is the service ordinal the caller
/// loaded; the other volatiles and the flags are the live ones, which the stub
/// does not change. # C: O(1)
pub fn caller_view(frame: &X64Registers, stub: &StubFrame) -> X64Registers {
    let mut caller = *frame;
    for (index, number) in X64_WINE_DISPATCHER_SAVED_ORDER.iter().copied().enumerate() {
        let value = slot(stub, X64_WINE_DISPATCHER_SAVED + 8 * index);
        match number {
            REG_RBX => caller.rbx = value, REG_RBP => caller.rbp = value,
            REG_RSI => caller.rsi = value, REG_RDI => caller.rdi = value,
            REG_R12 => caller.r12 = value, REG_R13 => caller.r13 = value,
            REG_R14 => caller.r14 = value, REG_R15 => caller.r15 = value,
            _ => {}
        }
    }
    caller.rax = frame.rdi & u64::from(u32::MAX);
    caller.rcx = slot(stub, X64_WINE_DISPATCHER_ARG0);
    caller.rip = slot(stub, X64_WINE_DISPATCHER_CALLER_RIP);
    caller.rsp = frame.rsp.wrapping_add(X64_WINE_DISPATCHER_FRAME_BYTES as u64);
    caller
}

/// The frame a completed service returns with when its caller context was
/// set: every register of `caller` but `Rax`, which carries the service's
/// status from `frame`, and the selectors, which stay the frame's. # C: O(1)
pub fn resumed(frame: &X64Registers, caller: &X64Registers) -> X64Registers {
    X64Registers { rax: frame.rax, cs: frame.cs, ss: frame.ss, ..*caller }
}

/// A caller context set while its thread was in a service, keyed by the stub
/// frame's stack pointer: a nested service (one entered from a user callback
/// of the first) has its own, lower, stub frame and is not this one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Held { key: u64, regs: X64Registers }

/// The per-thread holder of a caller context set inside a service.
pub struct Caller { armed: AtomicBool, held: Spinlock<Option<Held>, TaskListClass> }

impl Caller {
    pub const fn new() -> Self { Self { armed: AtomicBool::new(false), held: Spinlock::new(None) } }

    /// Whether anything is held: the return path's one load. # C: O(1)
    pub fn armed(&self) -> bool { self.armed.load(Ordering::Acquire) }

    /// The context set against the stub frame at `key`, if any. # C: O(1)
    pub fn get(&self, key: u64) -> Option<X64Registers> {
        if !self.armed.load(Ordering::Acquire) { return None; }
        self.held.lock().filter(|held| held.key == key).map(|held| held.regs)
    }

    /// Hold `regs` as the caller context of the stub frame at `key`. A
    /// thread is in one service at a time, so this replaces any other.
    /// # C: O(1)
    pub fn set(&self, key: u64, regs: X64Registers) {
        *self.held.lock() = Some(Held { key, regs });
        self.armed.store(true, Ordering::Release);
    }

    /// Take the context held for the stub frame at `key`. # C: O(1)
    pub fn take(&self, key: u64) -> Option<X64Registers> {
        if !self.armed.load(Ordering::Acquire) { return None; }
        let mut held = self.held.lock();
        let regs = held.filter(|held| held.key == key).map(|held| held.regs)?;
        *held = None;
        self.armed.store(false, Ordering::Release);
        Some(regs)
    }

    /// Drop anything held (thread teardown). # C: O(1)
    pub fn clear(&self) {
        *self.held.lock() = None;
        self.armed.store(false, Ordering::Release);
    }
}

impl Default for Caller { fn default() -> Self { Self::new() } }

/// The context `NtGetContextThread` reports for resume `frame`: outside a
/// service the frame itself; in one, the context held for its stub frame, else
/// the caller view `stub` (read at `frame.rsp`) yields. `None` when the frame
/// is in a service and its stub frame could not be read. # C: O(1)
pub fn context_of(frame: &X64Registers, dispatcher: Option<u64>, caller: &Caller,
    stub: impl FnOnce(u64) -> Option<StubFrame>) -> Option<X64Registers> {
    match dispatcher.map(|dispatcher| position(frame.rip, dispatcher)) {
        None | Some(Position::Outside) => Some(*frame),
        Some(_) => caller.get(frame.rsp).or_else(|| stub(frame.rsp).map(|stub| caller_view(frame, &stub))),
    }
}

/// What a context set against resume `frame` does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetTarget {
    /// Write the frame itself.
    Frame,
    /// Hold the new caller context for the stub frame at this stack pointer;
    /// the frame stays the stub's.
    Service(u64),
}

/// # C: O(1)
pub fn set_target(frame: &X64Registers, dispatcher: Option<u64>) -> SetTarget {
    match dispatcher.map(|dispatcher| position(frame.rip, dispatcher)) {
        None | Some(Position::Outside) => SetTarget::Frame,
        Some(_) => SetTarget::Service(frame.rsp),
    }
}

/// The frame to return to user mode with, when `frame` has completed its
/// service and a caller context was set for it: taken from `caller`, so it
/// applies once. `None` leaves the frame as it is — outside a service, at a
/// restart (the stub re-enters its own `syscall` and the held context waits
/// for the completion), or with nothing held. `restarting` names a pass whose
/// interrupted service has not yet been rewound. # C: O(1)
pub fn settle(frame: &X64Registers, dispatcher: Option<u64>, restarting: bool, caller: &Caller) -> Option<X64Registers> {
    if restarting || dispatcher.map(|dispatcher| position(frame.rip, dispatcher)) != Some(Position::Returned) { return None; }
    caller.take(frame.rsp).map(|regs| resumed(frame, &regs))
}

#[cfg(test)]
#[path = "service_frame/tests.rs"]
mod tests;
