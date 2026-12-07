use sched::{Task, nt_native_thread::Phase};
use syscall::nt_native_thread as abi;

#[cfg(target_arch = "x86_64")]
type Registers = hal_x86_64::PtRegs;
#[cfg(target_arch = "aarch64")]
type Registers = hal_aarch64::SvcFrame;

fn registers() -> *mut Registers {
    #[cfg(target_arch = "x86_64")] { hal_x86_64::current_pt_regs() }
    #[cfg(target_arch = "aarch64")] { crate::arch_frame::current_svc_frame() }
}

/// Run the registered native factory for one creation request and answer
/// with the status it returns (`31fd` `Routine` entry); the caller retires
/// the request. # Sleeps: yes
pub(super) fn factory(entry: u64, return_leg: u64, request: abi::FactoryRequest) -> u64 {
    use crate::nt_user_callback::sync::{self, Entry, PAYLOAD};
    let mut payload = [0u8; 16];
    payload[..8].copy_from_slice(&request.creator.to_le_bytes());
    payload[8..].copy_from_slice(&request.generation.to_le_bytes());
    let status = sync::call(Entry::Routine { entry, args: [PAYLOAD, 0, 0, 0], return_leg }, &payload)
        .ok().and_then(|reply| sync::read_reply(&reply, 8)).and_then(|bytes| bytes.try_into().ok())
        .map_or(abi::INVALID, u64::from_le_bytes);
    status
}

pub(super) fn enter(task: &Task) -> u64 {
    let frame = registers();
    if frame.is_null() || super::creation::factory(task).is_none() { return abi::INVALID; }
    let child = match task.nt_native_thread.lock().child {
        Some(child) if child.phase == Phase::Published => child,
        _ => return abi::NOT_READY,
    };
    if child.system { return enter_native(task, frame); }
    // The attached child starts like every other thread (`nt_thread_start`):
    // the runtime's initialization thunk with the startup record on its
    // Windows stack. It leaves PE through thread termination, which restores
    // the native continuation saved below.
    let Ok(started) = crate::nt_thread_start::entry(task.thread_group.nt_thread_start(), child.start, child.parameter,
        child.stack, (child.stack + child.size) & !15) else { return abi::INVALID; };
    if uaccess::copy_to_user(started.context, &started.image[..]).is_err() { return abi::INVALID; }
    let mut state = task.nt_native_thread.lock();
    if !state.advance(Phase::Published, Phase::Running) { return abi::INVALID; }
    let mut saved = [0u64; 40];
    const _: () = assert!(core::mem::size_of::<Registers>() <= 320);
    // SAFETY: complete active register frame fits the aligned task-owned buffer.
    unsafe { core::ptr::copy_nonoverlapping(frame.cast::<u8>(), saved.as_mut_ptr().cast::<u8>(), core::mem::size_of::<Registers>()); }
    state.resume = Some(saved);
    drop(state);
    // At its start entry: the native start ends (`Attachment::finish_start`).
    task.nt_native_thread.finish_start();
    // SAFETY: only this child consumes its prepared entry/stack on syscall return.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        { (*frame).rip = started.pc; (*frame).rsp = started.stack_pointer; (*frame).rcx = started.context; }
        #[cfg(target_arch = "aarch64")]
        { (*frame).elr_el1 = started.pc; (*frame).sp_el0 = started.context; (*frame).gp[0] = started.context;
          (*frame).retval = started.context; (*frame).x18_x29[0] = task.nt_teb(); }
    }
    #[cfg(target_arch = "x86_64")] { 0 }
    #[cfg(target_arch = "aarch64")] { started.context }
}

/// A system thread enters no PE: its continuation is saved exactly as for a
/// PE entry, and ENTER answers `ENTERED_NATIVE` at the same point, where the
/// child runs its native start. Its RETURN or a consumed termination resumes
/// the saved continuation with the exit status. # C: O(1)
fn enter_native(task: &Task, frame: *mut Registers) -> u64 {
    let mut state = task.nt_native_thread.lock();
    if !state.advance(Phase::Published, Phase::Running) { return abi::INVALID; }
    let mut saved = [0u64; 40];
    // SAFETY: complete active register frame fits the aligned task-owned buffer.
    unsafe { core::ptr::copy_nonoverlapping(frame.cast::<u8>(), saved.as_mut_ptr().cast::<u8>(), core::mem::size_of::<Registers>()); }
    state.resume = Some(saved);
    drop(state);
    task.nt_native_thread.finish_start();
    abi::ENTERED_NATIVE
}

/// `START`: the process's initial thread, its native start done, resumes at
/// the runtime's initialization thunk with its startup record — the start
/// entry every thread has (`nt_thread_start`). Through the kernel, so the
/// thread's native start ends here and a suspension holds it before the
/// thunk's first instruction. # C: O(1)
pub(super) fn start(task: &Task, entry: u64, stack: u64, record: u64) -> u64 {
    let frame = registers();
    let attached = task.nt_native_thread.lock().child.is_some();
    let init_thunk = task.thread_group.nt_thread_start().map(|start| start.init_thunk);
    if frame.is_null() || !sched::nt_native_thread::start_admitted(task.nt_native_thread.starting(), attached, init_thunk, entry, stack, record) {
        return abi::INVALID;
    }
    // SAFETY: the live syscall frame of this thread, consumed by its return.
    if !unsafe { resume_at_start(frame, entry, stack, record) } { return abi::INVALID; }
    task.nt_native_thread.finish_start();
    abi::SUCCESS
}

/// Point the syscall frame at the start entry. # SAFETY: `frame` is the
/// current thread's live syscall frame.
#[cfg(target_arch = "x86_64")]
unsafe fn resume_at_start(frame: *mut Registers, entry: u64, stack: u64, record: u64) -> bool {
    // SAFETY: forwarded caller contract.
    unsafe { (*frame).rip = entry; (*frame).rsp = stack; (*frame).rcx = record; }
    true
}

/// The NT personality is x86-64 only: no start entry to resume.
/// # SAFETY: none required; the frame is not touched.
#[cfg(target_arch = "aarch64")]
unsafe fn resume_at_start(_frame: *mut Registers, _entry: u64, _stack: u64, _record: u64) -> bool { false }

pub(super) fn return_native(task: &Task, status: u32) -> u64 {
    let frame = registers();
    // SAFETY: current syscall frame belongs to this native child on this CPU.
    unsafe { return_native_at(task, status, frame) }
}

pub(super) unsafe fn return_native_at(task: &Task, status: u32, frame: *mut Registers) -> u64 {
    if frame.is_null() { return abi::INVALID; }
    let mut state = task.nt_native_thread.lock();
    let Some((saved, status)) = state.finish(status) else { return abi::INVALID; };
    // A thread no termination named exits with the code its routine returned.
    task.nt_termination.exit_code.settle(status);
    // SAFETY: ENTER copied this exact architecture frame on the same canonical Task.
    unsafe { core::ptr::copy_nonoverlapping(saved.as_ptr().cast::<u8>(), frame.cast::<u8>(), core::mem::size_of::<Registers>()); }
    // SAFETY: syscall return consumes this restored native continuation and result.
    unsafe {
        #[cfg(target_arch = "x86_64")] { (*frame).rax = status as u64; }
        #[cfg(target_arch = "aarch64")] { (*frame).gp[0] = status as u64; (*frame).retval = status as u64; }
    }
    status as u64
}
