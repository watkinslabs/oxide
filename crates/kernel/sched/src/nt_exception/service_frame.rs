// A context set on a thread whose NT service was interrupted.
//
// A thread blocked in an NT service and pulled out of it (a debugger's
// context request runs as system work, a suspension, a Linux signal) leaves
// the service with the restart code: its trap frame is the caller's, just
// past the `syscall`, and the return path rewinds it two bytes so the same
// call re-enters with the same registers. That is how an NT wait continues
// here, as a native kernel re-enters a wait after a kernel APC.
//
// A context set in that window must not land in the frame: the rewind would
// start the new context two bytes early, and the re-entered service would
// read the new registers as its arguments. It is held instead, keyed by the
// interrupted frame, and reported by every later get; the frame stays the
// service's, re-enters and completes, and the completed service returns
// straight to the held context with its own status in `Rax`.

use super::context::X64Registers;
use core::sync::atomic::{AtomicBool, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};

/// Length of the `syscall` instruction a restart rewinds over.
pub const SYSCALL_BYTES: u64 = 2;

/// Where a resume frame stands relative to the interrupted service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Position {
    /// Not the interrupted service's frame: the frame is the context.
    Outside,
    /// Rewound onto its `syscall`, about to re-enter the service.
    Entering,
    /// Just past the `syscall`: in the service, or returned from it.
    Returned,
}

/// The interrupted service: where its caller resumes (just past the
/// `syscall`), its stack pointer, and any context set while it ran.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Interrupted { rip: u64, rsp: u64, held: Option<X64Registers> }

impl Interrupted {
    fn position(&self, frame: &X64Registers) -> Position {
        if frame.rsp != self.rsp { Position::Outside }
        else if frame.rip == self.rip { Position::Returned }
        else if frame.rip == self.rip.wrapping_sub(SYSCALL_BYTES) { Position::Entering }
        else { Position::Outside }
    }
}

/// The per-thread record of an interrupted NT service.
pub struct Service { armed: AtomicBool, slot: Spinlock<Option<Interrupted>, TaskListClass> }

impl Default for Service { fn default() -> Self { Self::new() } }

impl Service {
    pub const fn new() -> Self { Self { armed: AtomicBool::new(false), slot: Spinlock::new(None) } }

    /// Whether a service is recorded: the return path's one load. # C: O(1)
    pub fn armed(&self) -> bool { self.armed.load(Ordering::Acquire) }

    /// Record that the service `frame` returns from was interrupted and will
    /// restart. A context held for this same frame (an earlier interruption
    /// of the same call) is kept. # C: O(1)
    pub fn interrupt(&self, frame: &X64Registers) {
        let mut slot = self.slot.lock();
        let held = slot.filter(|old| old.position(frame) == Position::Returned).and_then(|old| old.held);
        *slot = Some(Interrupted { rip: frame.rip, rsp: frame.rsp, held });
        self.armed.store(true, Ordering::Release);
    }

    fn recorded(&self, frame: &X64Registers) -> Option<Interrupted> {
        if !self.armed() { return None; }
        let slot = *self.slot.lock();
        slot.filter(|record| record.position(frame) != Position::Outside)
    }

    /// The context `NtGetContextThread` reports for resume `frame`: outside
    /// an interrupted service the frame itself; inside one, the context set
    /// while it ran, else the frame as its caller resumes it (just past the
    /// `syscall`, even once rewound onto it). # C: O(1)
    pub fn context_of(&self, frame: &X64Registers) -> X64Registers {
        match self.recorded(frame) {
            None => *frame,
            Some(record) => record.held.unwrap_or(X64Registers { rip: record.rip, ..*frame }),
        }
    }

    /// Hold `regs` as the context of the interrupted service `frame` is in.
    /// `false` when `frame` is not in one: the caller writes the frame.
    /// # C: O(1)
    pub fn set(&self, frame: &X64Registers, regs: X64Registers) -> bool {
        let mut slot = self.slot.lock();
        match slot.as_mut().filter(|record| record.position(frame) != Position::Outside) {
            Some(record) => { record.held = Some(regs); true }
            None => false,
        }
    }

    /// The frame to return to user mode with when `frame` is the interrupted
    /// service completing (`Returned`, no restart owed by this pass): the
    /// held context with the service's status in `Rax` and the frame's
    /// selectors, else the frame unchanged (`None`). The record ends there.
    /// A frame still owing or past its rewind keeps the record. # C: O(1)
    pub fn settle(&self, frame: &X64Registers, restarting: bool) -> Option<X64Registers> {
        if restarting || !self.armed() { return None; }
        let mut slot = self.slot.lock();
        let record = (*slot).filter(|record| record.position(frame) == Position::Returned)?;
        *slot = None;
        self.armed.store(false, Ordering::Release);
        record.held.map(|held| X64Registers { rax: frame.rax, cs: frame.cs, ss: frame.ss, ..held })
    }
}

#[cfg(test)]
#[path = "service_frame/tests.rs"]
mod tests;
