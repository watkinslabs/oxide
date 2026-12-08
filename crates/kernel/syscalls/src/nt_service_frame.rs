//! Live-frame side of `sched::nt_exception::service_frame`: the one place a
//! thread's saved entry frame becomes the user context a caller reads or
//! writes, and where a caller context set inside a service is applied when
//! the service completes.

#![cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]

use sched::nt_exception::context::X64Registers;
use sched::nt_exception::service_frame::{self, StubFrame};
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

/// The dispatcher stub address of `task`'s process, when it has the NT
/// runtime support region. # C: O(log N_address_spaces)
pub(crate) fn dispatcher(task: &Task) -> Option<u64> {
    let mm = task.clone_mm()?;
    elf_load::elf_modules::nt_support(mm.root_pa()).map(|support| support.wine_dispatcher)
}

/// The stub frame at `rsp` in `task`'s address space, which need not be the
/// current one (a debugger reading a stopped thread). # C: O(frame bytes)
pub(crate) fn read_stub(task: &Task, rsp: u64) -> Option<StubFrame> {
    let mm = task.clone_mm()?;
    let mut stub = [0u8; pe::nt_stub::X64_WINE_DISPATCHER_FRAME_BYTES];
    (pmm::user_as::access_remote_read(&mm, rsp, &mut stub, false) == stub.len()).then_some(stub)
}

/// `task`'s user context for resume `frame`: the frame, or its service
/// caller's context. `None` when that caller's stub frame is unreadable.
/// # C: O(frame bytes)
pub(crate) fn context(task: &Task, frame: &hal_x86_64::PtRegs) -> Option<X64Registers> {
    service_frame::context_of(&regs_of(frame), dispatcher(task), &task.nt_service_caller, |rsp| read_stub(task, rsp))
}

/// Make `regs` (already a complete, validated user context) `task`'s
/// context: written into `frame`, or, when `frame` is in a service, held for
/// that service's completion with the frame left the stub's.
/// `Some(frame)` when the frame changed and must be written back. # C: O(1)
pub(crate) fn set_context(task: &Task, frame: &hal_x86_64::PtRegs, regs: &X64Registers) -> Option<hal_x86_64::PtRegs> {
    match service_frame::set_target(&regs_of(frame), dispatcher(task)) {
        service_frame::SetTarget::Frame => { let mut next = *frame; store(&mut next, regs); Some(next) }
        service_frame::SetTarget::Service(key) => {
            let mut sanitized = *regs;
            sanitized.rflags = hal::uregs::x86_64::sigreturn_eflags(frame.rflags, regs.rflags);
            task.nt_service_caller.set(key, sanitized);
            None
        }
    }
}

/// Apply a caller context held for the service `regs` returns from:
/// `restarting` when this pass has not yet rewound an interrupted service.
/// The status in `Rax` stays the service's.
/// # SAFETY: `regs` is the live return-to-user frame this pass owns.
/// # C: O(1) with nothing held
pub(crate) unsafe fn settle(task: &Task, regs: *mut hal_x86_64::PtRegs, restarting: bool) {
    if !task.nt_service_caller.armed() { return; }
    // SAFETY: caller's contract — this pass exclusively owns the live frame.
    let frame = unsafe { &mut *regs };
    if let Some(next) = service_frame::settle(&regs_of(frame), dispatcher(task), restarting, &task.nt_service_caller) {
        let rax = frame.rax;
        store(frame, &next);
        frame.rax = rax;
    }
}
