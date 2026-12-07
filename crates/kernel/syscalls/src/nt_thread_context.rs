//! `NtGetContextThread` / `NtSetContextThread` over the register set a thread
//! resumes with.
//!
//! Three owners of that set, by where the target is:
//! - the caller itself: its own saved entry frame and live FPU;
//! - a thread stopped in a debug event's exception wait: its saved entry
//!   frame and saved FPU image, quiescent until the debugger continues it,
//!   so a debugger's set is what it resumes with;
//! - any other thread: the target reads or writes its own frame as system
//!   work at its next return to user mode (delivered even while suspended),
//!   the caller blocked until it has. A thread that has run nothing of its
//!   own sits at its start entry; its context is the startup record the
//!   runtime's thunk resumes, as the reference reports a new thread's
//!   initial context and takes a set of it before the thread starts.
//!
//! The group rules are `sched::nt_exception::thread_context`'s.

#![cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use sched::nt_exception::context::{X64Registers, X64_FLT_SAVE_BYTES};
use sched::nt_exception::thread_context::{at_start_entry, owner, start_mxcsr, start_record_at, start_resume_rip, start_resume_rsp,
    x64_apply_context, x64_get_context, x64_get_start_context, x64_requested_debug, x64_set_start_context, Owner};
use sched::nt_exception::CONTEXT_BYTES;
use sched::{task_work, Task};
use sync::{Spinlock, TaskList as TaskListClass};
use syscall::nt::{self, NtCall};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;
const STATUS_THREAD_IS_TERMINATING: u64 = 0xc000_004b;
/// `CONTEXT.FltSave.MxCsr` inside the legacy image.
const FXSAVE_MXCSR: usize = 0x18;

type Fpu = [u8; X64_FLT_SAVE_BYTES];

/// The two operations, carrying the caller's `CONTEXT` record.
#[derive(Clone, Copy)]
enum Op { Get, Set }

fn regs_of(frame: &hal_x86_64::PtRegs) -> X64Registers {
    X64Registers { rax: frame.rax, rcx: frame.rcx, rdx: frame.rdx, rbx: frame.rbx, rsp: frame.rsp, rbp: frame.rbp,
        rsi: frame.rsi, rdi: frame.rdi, r8: frame.r8, r9: frame.r9, r10: frame.r10, r11: frame.r11, r12: frame.r12,
        r13: frame.r13, r14: frame.r14, r15: frame.r15, rip: frame.rip, rflags: frame.rflags,
        cs: frame.cs as u16, ss: frame.ss as u16 }
}

fn store(frame: &mut hal_x86_64::PtRegs, regs: &X64Registers) {
    (frame.rax, frame.rcx, frame.rdx, frame.rbx, frame.rbp, frame.rsi, frame.rdi) =
        (regs.rax, regs.rcx, regs.rdx, regs.rbx, regs.rbp, regs.rsi, regs.rdi);
    (frame.r8, frame.r9, frame.r10, frame.r11, frame.r12, frame.r13, frame.r14, frame.r15) =
        (regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15);
    frame.rip = regs.rip;
    frame.rsp = regs.rsp;
    // User-modifiable flags only, as a signal return takes them.
    frame.rflags = hal::uregs::x86_64::sigreturn_eflags(frame.rflags, regs.rflags);
}

/// The thread's FPU legacy image. `running` names the caller's own task,
/// whose registers are live; a stopped task's image is its saved one.
/// # SAFETY: `task` is current (`running`) or quiescent.
unsafe fn read_fpu(task: &Task, running: bool) -> Fpu {
    let mut image = [0u8; X64_FLT_SAVE_BYTES];
    // SAFETY: the caller's contract — the slot has one mutator here; a save establishes the image first for a running task.
    unsafe {
        let state = (*task.security.fpu_state.get()).as_mut_ptr();
        if running { hal_x86_64::fpu_save(state.cast::<hal_x86_64::FpuStateX86_64>()); }
        core::ptr::copy_nonoverlapping(state, image.as_mut_ptr(), X64_FLT_SAVE_BYTES);
    }
    image
}

/// Install `image` as the thread's FPU legacy image; a stopped task loads it
/// when it is next switched in. # SAFETY: as `read_fpu`.
unsafe fn write_fpu(task: &Task, running: bool, image: &Fpu) {
    // SAFETY: the caller's contract — single mutator of this aligned slot; the save keeps the extended header valid.
    unsafe {
        let state = (*task.security.fpu_state.get()).as_mut_ptr();
        if running { hal_x86_64::fpu_save(state.cast::<hal_x86_64::FpuStateX86_64>()); }
        core::ptr::copy_nonoverlapping(image.as_ptr(), state, X64_FLT_SAVE_BYTES);
        if running { hal_x86_64::fpu_restore(state.cast::<hal_x86_64::FpuStateX86_64>()); }
    }
}

/// Set `task`'s debug registers from the debug group `record` names, before
/// any other group: a refused value changes nothing else. The running task
/// loads them at once; any other loads them when next switched in.
fn set_debug(task: &Task, running: bool, record: &[u8; CONTEXT_BYTES]) -> Result<(), u64> {
    let Some(values) = x64_requested_debug(record) else { return Ok(()); };
    sched::debugreg::x86::set_context_values(task, &values).map_err(|_| STATUS_INVALID_PARAMETER)?;
    // SAFETY: a running `task` is the one on this CPU, in its own system work or service.
    if running { unsafe { sched::debugreg::x86::install_current(task) }; }
    Ok(())
}

/// Run `op` against `task`'s saved entry frame and FPU image, `record` the
/// caller's `CONTEXT`. # SAFETY: `task` is current (`running`) or quiescent.
unsafe fn perform(task: &Task, running: bool, op: Op, record: &mut [u8; CONTEXT_BYTES]) -> Result<(), u64> {
    let mut frame = crate::ptrace::frame::read(task).ok_or(STATUS_ACCESS_DENIED)?;
    if matches!(op, Op::Set) { set_debug(task, running, record)?; }
    if running && task.thread_group.nt_thread_start().is_some_and(|start| at_start_entry(frame.rip, frame.rsp, frame.rcx, start.init_thunk)) {
        return on_start_record(task, &mut frame, op, record);
    }
    let regs = regs_of(&frame);
    match op {
        Op::Get => {
            // SAFETY: perform's own contract — `task` is current or quiescent.
            let floating = unsafe { read_fpu(task, running) };
            let debug = sched::debugreg::x86::context_values(task);
            x64_get_context(record, &regs, Some(&floating), Some(&debug), hal_x86_64::USER_SS_SELECTOR as u16);
        }
        Op::Set => {
            let applied = x64_apply_context(record, &regs);
            // A non-canonical return address or stack would fault the return
            // to user mode itself rather than the thread.
            if hal::UserVirtAddr::new(applied.regs.rip).is_none() || hal::UserVirtAddr::new(applied.regs.rsp).is_none() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if let Some(image) = applied.floating.as_ref() {
                let mxcsr = u32::from_le_bytes(image[FXSAVE_MXCSR..FXSAVE_MXCSR + 4].try_into().unwrap());
                if mxcsr & !hal_x86_64::mxcsr_feature_mask() != 0 { return Err(STATUS_INVALID_PARAMETER); }
                // SAFETY: perform's own contract — `task` is current or quiescent.
                unsafe { write_fpu(task, running, image) };
            }
            store(&mut frame, &applied.regs);
            crate::ptrace::frame::write(task, &frame).ok_or(STATUS_ACCESS_DENIED)?;
        }
    }
    Ok(())
}

/// Run `op` against the startup record of `task`, a thread at its start
/// entry (`at_start_entry`), on its own stack in the current address space.
/// A set that moves the resume stack moves the record below the new stack
/// pointer, so the bytes the caller placed at and above it stay its own.
fn on_start_record(task: &Task, frame: &mut hal_x86_64::PtRegs, op: Op, record: &mut [u8; CONTEXT_BYTES]) -> Result<(), u64> {
    let mut start: alloc::boxed::Box<[u8; CONTEXT_BYTES]> = alloc::vec![0u8; CONTEXT_BYTES].into_boxed_slice().try_into().map_err(|_| STATUS_NO_MEMORY)?;
    uaccess::copy_from_user(&mut start[..], frame.rcx).map_err(|_| STATUS_ACCESS_DENIED)?;
    if matches!(op, Op::Get) { x64_get_start_context(record, &start, &sched::debugreg::x86::context_values(task)); return Ok(()); }
    x64_set_start_context(&mut start, record);
    if hal::UserVirtAddr::new(start_resume_rip(&start)).is_none() || hal::UserVirtAddr::new(start_resume_rsp(&start)).is_none() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if start_mxcsr(&start) & !hal_x86_64::mxcsr_feature_mask() != 0 { return Err(STATUS_INVALID_PARAMETER); }
    let (at, entry) = start_record_at(start_resume_rsp(&start)).ok_or(STATUS_INVALID_PARAMETER)?;
    uaccess::copy_to_user(at, &start[..]).map_err(|_| STATUS_INVALID_PARAMETER)?;
    (frame.rcx, frame.rsp) = (at, entry);
    crate::ptrace::frame::write(task, frame).ok_or(STATUS_ACCESS_DENIED)
}

/// One operation a target thread runs on itself for a caller.
struct Request {
    op: Op,
    record: Spinlock<[u8; CONTEXT_BYTES], TaskListClass>,
    done: AtomicBool,
    status: Spinlock<u64, TaskListClass>,
    waiters: sched::live::WaitList,
}

impl task_work::Callback for Request {
    fn run(self: Arc<Self>, task: &Task, _token: task_work::TaskWork) {
        let mut record = *self.record.lock();
        // SAFETY: task work runs on its owner, at its return to user mode; its frame and FPU are its own.
        let status = match unsafe { perform(task, true, self.op, &mut record) } { Ok(()) => STATUS_SUCCESS, Err(status) => status };
        *self.record.lock() = record;
        *self.status.lock() = status;
        self.done.store(true, Ordering::Release);
        self.waiters.wake_all();
    }
}

/// Run `op` on `target` through the owner its state selects.
/// # Sleeps: yes (remote, until the target ran it)
fn on_target(cur: &Task, target: &Arc<Task>, op: Op, record: &mut [u8; CONTEXT_BYTES]) -> Result<(), u64> {
    match owner(target.tid == cur.tid, target.nt_debug_stopped.load(Ordering::Acquire)) {
        // SAFETY: the caller's own frame and FPU, in its own system service.
        Owner::Caller => return unsafe { perform(cur, true, op, record) },
        // SAFETY: a thread stopped in a debug event sleeps until continued;
        // its frame and saved FPU image are quiescent.
        Owner::Stopped => return unsafe { perform(target, false, op, record) },
        Owner::Target => {}
    }
    let request = Arc::new(Request { op, record: Spinlock::new(*record), done: AtomicBool::new(false),
        status: Spinlock::new(STATUS_THREAD_IS_TERMINATING), waiters: sched::live::WaitList::new() });
    let token = task_work::TaskWork::try_new().ok_or(STATUS_NO_MEMORY)?;
    if sched::live::nt_suspend::add_system_work(target, token, Arc::clone(&request)).is_err() {
        return Err(STATUS_THREAD_IS_TERMINATING);
    }
    // SAFETY: process context of a system service; the predicate reads the
    // state the target publishes before waking this list.
    let outcome = unsafe { sched::live::wait_event_killable(&request.waiters, || request.done.load(Ordering::Acquire)) };
    if outcome != sched::WaitOutcome::Ready { return Err(STATUS_THREAD_IS_TERMINATING); }
    *record = *request.record.lock();
    let status = *request.status.lock();
    if status == STATUS_SUCCESS { Ok(()) } else { Err(status) }
}

/// The shared shim: resolve, admit, copy the record in, run, copy it out.
/// # Sleeps: yes
fn service(call: NtCall, op: Op) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let (thread, context, access) = match (nt::decode_thread(call), op) {
        (Ok(nt::NtThreadCall::GetContext { thread, context }), Op::Get) => (thread, context, crate::nt_access::THREAD_GET_CONTEXT),
        (Ok(nt::NtThreadCall::SetContext { thread, context }), Op::Set) => (thread, context, crate::nt_access::THREAD_SET_CONTEXT),
        _ => return STATUS_INVALID_PARAMETER,
    };
    let table = cur.thread_group.nt_handles();
    let target = match crate::nt_dispatch::resolve_thread_target(&cur, thread, &table, access) {
        Ok(target) => target, Err(status) => return status,
    };
    if target.nt_native_thread.lock().system_thread() { return STATUS_ACCESS_DENIED; } // `31n§2`
    if let Err(status) = crate::nt_thread_lifecycle::apc_target(target.nt_termination.is_complete()) { return status; }
    let mut record = [0u8; CONTEXT_BYTES];
    if uaccess::copy_from_user(&mut record, context.as_u64()).is_err() { return STATUS_INVALID_PARAMETER; }
    if let Err(status) = on_target(&cur, &target, op, &mut record) { return status; }
    if matches!(op, Op::Get) && uaccess::copy_to_user(context.as_u64(), &record).is_err() { return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

/// `NtGetContextThread`. # Sleeps: yes
pub(crate) fn get(call: NtCall) -> u64 { service(call, Op::Get) }

/// `NtSetContextThread`. # Sleeps: yes
pub(crate) fn set(call: NtCall) -> u64 { service(call, Op::Set) }
