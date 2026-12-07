//! Arm the Windows user exception dispatcher from scheduler-owned state.

#![cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]

use crate::arch_frame::UserRegs;
use sched::nt_exception::context::{x64_context, x64_dispatch_rflags, x64_write_context_ex, x64_write_floating, X64Registers, X64_FLT_SAVE_BYTES};
use sched::nt_exception::thread_context::{x64_write_debug, CONTEXT_DEBUG_REGISTERS};
use sched::nt_exception::CONTEXT_BYTES;

/// The interrupted register set the dispatcher frame reports.
///
/// A hardware trap publishes no context: the trap frame's per-CPU pointer is
/// not safe to dereference from the fault path once the resolver may have
/// switched tasks. This pass owns the live frame, so the capture happens
/// here — the same place the reference runtime reads its own saved frame when
/// it raises an exception out of a system call.
/// # SAFETY: `regs` is the live return-to-user frame owned by this pass.
/// # C: O(1)
unsafe fn capture(task: &sched::Task, regs: *const UserRegs) -> [u8; CONTEXT_BYTES] {
    // SAFETY: the return-to-user loop owns this task's live entry frame for the duration of the delivery pass.
    let frame = unsafe { &*regs };
    let registers = X64Registers {
        rax: frame.rax, rcx: frame.rcx, rdx: frame.rdx, rbx: frame.rbx,
        rsp: frame.rsp, rbp: frame.rbp, rsi: frame.rsi, rdi: frame.rdi,
        r8: frame.r8, r9: frame.r9, r10: frame.r10, r11: frame.r11,
        r12: frame.r12, r13: frame.r13, r14: frame.r14, r15: frame.r15,
        rip: frame.rip, rflags: frame.rflags,
        cs: frame.cs as u16, ss: frame.ss as u16,
    };
    let mut context = x64_context(&registers, hal_x86_64::USER_SS_SELECTOR as u16);
    task.debug_check_fpu_state("nt-exception-capture");
    let mut floating = [0u8; X64_FLT_SAVE_BYTES];
    // SAFETY: the running task owns its aligned FPU buffer on this CPU, and the save establishes the legacy image before it is copied out.
    unsafe {
        let state = (*task.security.fpu_state.get()).as_mut_ptr();
        hal_x86_64::fpu_save(state.cast::<hal_x86_64::FpuStateX86_64>());
        core::ptr::copy_nonoverlapping(state, floating.as_mut_ptr(), X64_FLT_SAVE_BYTES);
    }
    x64_write_floating(&mut context, &floating);
    // The dispatched context carries the thread's debug registers, so a
    // handler reads why a #DB fired and its edits reach `NtContinue`.
    x64_write_debug(&mut context, &sched::debugreg::x86::context_values(task));
    let flags = u32::from_le_bytes(context[pe::nt_context::CTX_FLAGS..pe::nt_context::CTX_FLAGS + 4].try_into().unwrap()) | CONTEXT_DEBUG_REGISTERS;
    context[pe::nt_context::CTX_FLAGS..pe::nt_context::CTX_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
    context
}

/// Build and arm the x86-64 exception frame.
///
/// The pending record is consumed only after every user write and the live
/// return-frame rewrite succeed. A refusal is TERMINAL — the record is retired
/// and the thread group ends with the exception code, the way the reference
/// aborts a thread whose exception frame cannot be built. Re-arming the slot
/// instead is the livelock: the work loop re-runs this arm on every kernel
/// entry, refuses on the same input, and never converges (KI-0459).
///
/// The FAULTING PC is not validated. An instruction fetch from an unmapped or
/// non-executable address is exactly the access violation being reported, and
/// the only memory this pass must validate is the stack it writes and the
/// dispatcher entry it jumps to.
/// # SAFETY: `regs` is the live return-to-user frame; the task's address space is active.
/// # C: O(log N_vmas)
/// # Ctx: return-to-user
/// # Sleeps: yes — the user-frame write can fault
pub unsafe fn deliver(regs: *mut UserRegs) -> bool {
    let Some(task) = sched::live::current() else { return false; };
    if !task.is_nt_personality() { return false; }
    // SAFETY: forwards the live return frame to the exception-frame builder.
    match unsafe { build_dispatch_frame(task, regs) } {
        Ok(delivered) => delivered,
        Err(status) => {
            let _ = task.nt_exception.fail_delivery();
            let _ = crate::nt_process_handles::exit_current_process(task, status as u32);
            false
        }
    }
}

/// Release exception context and user-frame buffers before group termination.
/// # SAFETY: the caller owns the task's live return frame.
#[inline(never)]
unsafe fn build_dispatch_frame(task: &sched::Task, regs: *mut UserRegs) -> Result<bool, i32> {
    let Some(pending) = task.nt_exception.begin_delivery() else { return Ok(false); };
    // A debugger sees the exception first. While it holds the event the
    // entry frame IS the thread's context: a raised exception's context is
    // staged into it, and a debugger's `NtSetContextThread` writes it
    // (`nt_thread_context`). Continued, the thread resumes with that frame;
    // not handled, it is dispatched with what the debugger left.
    let mut edited = false;
    if let Some(arc) = sched::registry::lookup(task.tid).filter(|arc| crate::nt_debug_object::is_debugged(arc)) {
        if let Some(context) = pending.context.as_ref() {
            // SAFETY: caller's contract — `regs` is this pass's live entry frame.
            unsafe { resume_at(context, regs) };
        }
        // SAFETY: caller's contract — this pass owns the live entry frame.
        let before = unsafe { *regs };
        task.nt_debug_stopped.store(true, core::sync::atomic::Ordering::Release);
        let status = crate::nt_debug_object::exception(&arc, &pending.record, pending.first_chance);
        task.nt_debug_stopped.store(false, core::sync::atomic::Ordering::Release);
        if status.is_some_and(crate::nt_debug_record::continues) {
            let _ = task.nt_exception.complete_delivery();
            return Ok(false);
        }
        // SAFETY: as above; the debugger's writes completed before it continued.
        edited = !same_registers(&before, unsafe { &*regs });
    }
    // A second chance the debugger did not continue ends the process: the
    // thread's own handlers already refused it, or (a fast-fail) never get it.
    if let sched::nt_exception::Disposition::Terminate(status) =
        sched::nt_exception::raise_disposition(&pending.record, pending.first_chance) { return Err(status); }
    // SAFETY: caller's contract — `regs` is this pass's live entry frame and no other consumer owns it.
    let mut context = match pending.context.filter(|_| !edited) { Some(context) => context, None => unsafe { capture(&task, regs) } };
    let refuse = || decide(&pending.record, false, None).map(|_| false);
    if !sched::nt_exception::prepare_dispatch_context(&pending.record, &mut context) { return refuse(); }
    let Ok(image) = crate::nt_context_image::decode(&context) else { return refuse(); };
    if image.validate_user_return(hal_x86_64::USER_CS_SELECTOR, hal_x86_64::USER_SS_SELECTOR).is_err() { return refuse(); }
    let Some(mm) = task.clone_mm() else { return refuse(); };
    let rip = image.registers[crate::nt_context_image::RestoreImage::RIP];
    let context_rsp = image.registers[crate::nt_context_image::RestoreImage::RSP];
    let Some(frame) = pe::nt_stub::x64_exception_frame(context_rsp, 0) else { return refuse(); };
    let writable = pe::nt_stub::valid_x64_exception_frame_range(frame.stack, |at| hal::UserVirtAddr::new(at)
        .and_then(|address| mm.find_vma(address))
        .map(|vma| (vma.start.as_u64(), vma.end.as_u64(), vma.prot.contains(vmm::VmaProt::WRITE))));
    if !writable { refused_frame(context_rsp, frame.stack, &mm); }
    let dispatcher = crate::nt_loader_proc::system_routine(&task, b"KiUserExceptionDispatcher");
    let Some(dispatcher) = decide(&pending.record, writable, dispatcher)? else { return Ok(false); };
    let mut user_frame = [0u8; pe::nt_stub::X64_EXCEPTION_FRAME_BYTES as usize];
    user_frame[..context.len()].copy_from_slice(&context);
    if !x64_write_context_ex(&mut user_frame) { return refuse(); }
    let record_at = pe::nt_stub::X64_EXCEPTION_RECORD_OFFSET as usize;
    user_frame[record_at..record_at + pending.record.len()].copy_from_slice(&pending.record);
    let rflags = u64::from(u32::from_le_bytes(context[EFLAGS_OFFSET..EFLAGS_OFFSET + 4].try_into().unwrap()));
    for (offset, value) in [(0u64, rip), (8, hal_x86_64::USER_CS_SELECTOR), (16, rflags),
                            (24, context_rsp), (32, hal_x86_64::USER_SS_SELECTOR)] {
        let offset = pe::nt_stub::X64_EXCEPTION_MACHINE_FRAME_OFFSET as usize + offset as usize;
        user_frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    if uaccess::copy_to_user(frame.stack, &user_frame).is_err() { return refuse(); }
    // SAFETY: the return frame is the active entry frame owned by this task; every user frame write completed above.
    let regs = unsafe { &mut *regs };
    regs.rip = dispatcher;
    regs.rsp = frame.stack;
    regs.rflags = x64_dispatch_rflags(regs.rflags);
    let _ = task.nt_exception.complete_delivery();
    Ok(true)
}

/// Resume the live frame at a raised exception's integer and control
/// context, when it is a valid user return. # C: O(1)
/// # SAFETY: `regs` is the live return-to-user frame owned by this pass.
unsafe fn resume_at(context: &[u8; CONTEXT_BYTES], regs: *mut UserRegs) {
    use crate::nt_context_image::RestoreImage as R;
    let Ok(image) = crate::nt_context_image::decode(context) else { return; };
    if image.validate_user_return(hal_x86_64::USER_CS_SELECTOR, hal_x86_64::USER_SS_SELECTOR).is_err() { return; }
    // SAFETY: the caller's contract — this pass owns the live frame.
    let regs = unsafe { &mut *regs };
    let r = &image.registers;
    if image.has_integer() {
        (regs.rax, regs.rcx, regs.rdx, regs.rbx, regs.rbp, regs.rsi, regs.rdi) = (r[R::RAX], r[R::RCX], r[R::RDX], r[R::RBX], r[R::RBP], r[R::RSI], r[R::RDI]);
        (regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15) = (r[R::R8], r[R::R9], r[R::R10], r[R::R11], r[R::R12], r[R::R13], r[R::R14], r[R::R15]);
    }
    regs.rip = r[R::RIP];
    regs.rsp = r[R::RSP];
}

/// One record of an exception frame the thread's stack cannot hold: the
/// thread ends with the exception, so the mapping it hit is named here.
/// # C: O(log N_vmas)
fn refused_frame(rsp: u64, stack: u64, mm: &vmm::AddressSpace) {
    klog::write_raw(b"[WINDOWS-PE-EXCEPTION-STACK] rsp=");
    klog::write_hex_u64(rsp);
    klog::write_raw(b" frame=");
    klog::write_hex_u64(stack);
    for at in [stack, rsp] {
        match hal::UserVirtAddr::new(at).and_then(|address| mm.find_vma(address)) {
            Some(vma) => {
                klog::write_raw(b" vma=");
                klog::write_hex_u64(vma.start.as_u64());
                klog::write_raw(b"-");
                klog::write_hex_u64(vma.end.as_u64());
                klog::write_raw(b"/");
                klog::write_hex_u64(vma.prot.bits() as u64);
            }
            None => klog::write_raw(b" vma=none"),
        }
    }
    klog::write_raw(b"\n");
}

/// Whether two frames hold the same user register set. # C: O(1)
fn same_registers(a: &UserRegs, b: &UserRegs) -> bool {
    [a.rax, a.rcx, a.rdx, a.rbx, a.rsp, a.rbp, a.rsi, a.rdi, a.r8, a.r9, a.r10, a.r11, a.r12, a.r13, a.r14, a.r15, a.rip, a.rflags]
        == [b.rax, b.rcx, b.rdx, b.rbx, b.rsp, b.rbp, b.rsi, b.rdi, b.r8, b.r9, b.r10, b.r11, b.r12, b.r13, b.r14, b.r15, b.rip, b.rflags]
}

/// Return the dispatcher or the termination status for an undeliverable frame.
/// # C: O(1)
fn decide(record: &[u8; sched::nt_exception::EXCEPTION_RECORD_BYTES], writable: bool,
    dispatcher: Option<u64>) -> Result<Option<u64>, i32>
{
    match sched::nt_exception::delivery_outcome(record, writable, dispatcher) {
        sched::nt_exception::Disposition::Dispatch => Ok(dispatcher),
        sched::nt_exception::Disposition::Terminate(status) => Err(status),
    }
}

/// `CONTEXT.EFlags`, whose value the machine frame reports unchanged: the
/// frame describes the INTERRUPTED thread, not the dispatcher's own state.
const EFLAGS_OFFSET: usize = 0x44;
