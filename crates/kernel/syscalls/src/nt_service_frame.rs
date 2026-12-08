//! Live-frame side of `sched::nt_exception::service_frame`: the one place a
//! thread's saved entry frame becomes the user context a caller reads or
//! writes, and where a context set while an interrupted NT service ran is
//! applied when that service completes.

#![cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]

use sched::nt_exception::context::X64Registers;
use sched::Task;

/// The register record of an entry frame. # C: O(1)
pub(crate) fn regs_of(frame: &hal_x86_64::PtRegs) -> X64Registers {
    X64Registers { rax: frame.rax, rcx: frame.rcx, rdx: frame.rdx, rbx: frame.rbx, rsp: frame.rsp, rbp: frame.rbp,
        rsi: frame.rsi, rdi: frame.rdi, r8: frame.r8, r9: frame.r9, r10: frame.r10, r11: frame.r11, r12: frame.r12,
        r13: frame.r13, r14: frame.r14, r15: frame.r15, rip: frame.rip, rflags: frame.rflags,
        cs: frame.cs as u16, ss: frame.ss as u16 }
}

/// Write `regs` into an entry frame: every general register, `Rip`, `Rsp`
/// and the user-modifiable flags (as a signal return takes them); the
/// selectors stay the frame's. # C: O(1)
pub(crate) fn store(frame: &mut hal_x86_64::PtRegs, regs: &X64Registers) {
    (frame.rax, frame.rcx, frame.rdx, frame.rbx, frame.rbp, frame.rsi, frame.rdi) =
        (regs.rax, regs.rcx, regs.rdx, regs.rbx, regs.rbp, regs.rsi, regs.rdi);
    (frame.r8, frame.r9, frame.r10, frame.r11, frame.r12, frame.r13, frame.r14, frame.r15) =
        (regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15);
    frame.rip = regs.rip;
    frame.rsp = regs.rsp;
    frame.rflags = hal::uregs::x86_64::sigreturn_eflags(frame.rflags, regs.rflags);
}

/// `task`'s user context for its resume `frame`. # C: O(1)
pub(crate) fn context(task: &Task, frame: &hal_x86_64::PtRegs) -> X64Registers {
    task.nt_service.context_of(&regs_of(frame))
}

/// Make `regs` (a complete, validated user context) `task`'s context:
/// held while `frame` is an interrupted service, else written into the
/// frame. `Some(frame)` when the frame changed and must be written back.
/// # C: O(1)
pub(crate) fn set_context(task: &Task, frame: &hal_x86_64::PtRegs, regs: &X64Registers) -> Option<hal_x86_64::PtRegs> {
    let mut sanitized = *regs;
    sanitized.rflags = hal::uregs::x86_64::sigreturn_eflags(frame.rflags, regs.rflags);
    if task.nt_service.set(&regs_of(frame), sanitized) { return None; }
    let mut next = *frame;
    store(&mut next, &sanitized);
    Some(next)
}

/// Record the interrupted service `regs` returns from with a restart code,
/// before any system work of this return can read or set the context.
/// # SAFETY: `regs` is the live return-to-user frame this pass owns.
/// # C: O(1)
pub(crate) unsafe fn interrupt(task: &Task, regs: *const hal_x86_64::PtRegs) {
    // SAFETY: caller's contract — this pass exclusively owns the live frame.
    task.nt_service.interrupt(&regs_of(unsafe { &*regs }));
}

/// Apply a context held for the interrupted service `regs` completes:
/// `restarting` when this pass has not yet rewound it. The status in `Rax`
/// stays the service's.
/// # SAFETY: `regs` is the live return-to-user frame this pass owns.
/// # C: O(1) with nothing recorded
pub(crate) unsafe fn settle(task: &Task, regs: *mut hal_x86_64::PtRegs, restarting: bool) {
    if !task.nt_service.armed() { return; }
    // SAFETY: caller's contract — this pass exclusively owns the live frame.
    let frame = unsafe { &mut *regs };
    if let Some(next) = task.nt_service.settle(&regs_of(frame), restarting) {
        let rax = frame.rax;
        store(frame, &next);
        frame.rax = rax;
    }
}
