//! Synchronous NT user-mode callbacks (`31fd`): the one way kernel work runs
//! user code and waits for its answer. `call` parks the calling kernel frame
//! on its own stack, enters user mode on a fresh level stack, and returns
//! when `NtCallbackReturn` completes that level.
#![cfg(target_os = "oxide-kernel")]
use super::sync_layout::{self, Arch, Interrupted};
use crate::arch_frame::UserRegs;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use sched::nt_callback::chain::{Level, Refused, Reply};
use sched::Task;
use sync::IrqGate;

#[cfg(target_arch = "x86_64")]
type ArchIrqGate = hal_x86_64::X86IrqGate;
#[cfg(target_arch = "aarch64")]
type ArchIrqGate = hal_aarch64::ArmIrqGate;
#[cfg(target_arch = "x86_64")]
const ARCH: Arch = Arch::X86_64;
#[cfg(target_arch = "aarch64")]
const ARCH: Arch = Arch::Aarch64;

pub(crate) const STATUS_NO_CALLBACK_ACTIVE: u64 = 0xc000_0258;
pub(crate) const STATUS_STACK_OVERFLOW: u64 = 0xc000_00fd;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ENTRYPOINT_NOT_FOUND: u64 = 0xc000_0139;
const TEB_EXCEPTION_LIST: u64 = 0;
const DISPATCHER: &[u8] = b"KiUserCallbackDispatcher";

/// What user code a level runs (`31fd§1`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Entry {
    /// `KiUserCallbackDispatcher` → `KernelCallbackTable[id](payload, len)`.
    Dispatcher { id: u32 },
    /// One user function; `args[i] == PAYLOAD` is replaced by the copied
    /// payload's address. `return_leg` ends in `NtCallbackReturn`.
    Routine { entry: u64, args: [u64; 4], return_leg: u64 },
}

/// Argument placeholder a `Routine` uses for its copied payload.
pub(crate) const PAYLOAD: u64 = u64::MAX;

/// Run user code and wait for its `NtCallbackReturn`. `Err` carries the
/// NTSTATUS of a call that never entered user mode.
/// # C: O(payload) plus the callback; # Sleeps: yes
/// # Ctx: NT syscall work fn, IRQs on, no lock held
pub(crate) fn call(entry: Entry, payload: &[u8]) -> Result<Reply, u64> {
    let mut owned = Vec::new();
    owned.try_reserve_exact(payload.len()).map_err(|_| STATUS_STACK_OVERFLOW)?;
    owned.extend_from_slice(payload);
    call_with(entry, &mut owned, |_, _| {})
}

/// As `call`, with `patch` run once the payload's user address is known and
/// before it is copied, for payloads that point into themselves.
/// # C: O(payload) plus the callback; # Sleeps: yes
/// # Ctx: NT syscall work fn, IRQs on, no lock held
pub(crate) fn call_with(entry: Entry, payload: &mut [u8], patch: impl FnOnce(u64, &mut [u8])) -> Result<Reply, u64> {
    let task = sched::live::current().filter(|task| task.is_nt_personality()).ok_or(STATUS_INVALID_PARAMETER)?;
    let waiting = crate::arch_frame::current_user_regs();
    if waiting.is_null() { return Err(STATUS_INVALID_PARAMETER); }
    // SAFETY: the live user frame of this syscall; read only — the waiting
    // frame is never rewritten (`31fd§3`).
    let waiting = unsafe { &*waiting };
    let from = interrupted(waiting);
    let (image, pc, regs) = match entry {
        Entry::Dispatcher { id } => {
            let pc = dispatcher(&task).ok_or(STATUS_ENTRYPOINT_NOT_FOUND)?;
            let at = sync_layout::dispatcher_data(ARCH, from.sp, payload.len()).ok_or(STATUS_STACK_OVERFLOW)?;
            patch(at, payload);
            let image = sync_layout::dispatcher(ARCH, from, id, payload).ok_or(STATUS_STACK_OVERFLOW)?;
            (image, pc, [0; 4])
        }
        Entry::Routine { entry, args, return_leg } => {
            let at = sync_layout::routine_data(from.sp, payload.len()).ok_or(STATUS_STACK_OVERFLOW)?;
            patch(at, payload);
            let (image, at) = sync_layout::routine(ARCH, from.sp, return_leg, payload).ok_or(STATUS_STACK_OVERFLOW)?;
            (image, entry, args.map(|arg| if arg == PAYLOAD { at } else { arg }))
        }
    };
    if uaccess::copy_to_user(image.at, &image.bytes).is_err() { return Err(STATUS_STACK_OVERFLOW); }
    let stack = sched::kstack::alloc().ok_or(STATUS_STACK_OVERFLOW)?;
    let top = stack.top();
    sched::kstack::note_owner(top, task.tid);
    let return_leg = match entry { Entry::Routine { return_leg, .. } => return_leg, Entry::Dispatcher { .. } => 0 };
    let frame = build_frame(top, waiting, pc, image.usp, regs, return_leg).ok_or(STATUS_STACK_OVERFLOW)?;
    let mut fp = [0u8; sched::nt_callback::FP_BYTES];
    crate::nt_callback_frame::save_fp(&task, &mut fp);
    let exception_list = uaccess::get_user_u64(task.nt_teb() + TEB_EXCEPTION_LIST).unwrap_or(0);
    // SAFETY: syscall process context with no lock held; restored below on
    // every path before returning to the caller.
    let flags = unsafe { ArchIrqGate::save_disable() };
    let level = task.nt_user_callbacks.lock().push(Level { stack, saved_sp: 0, reply: None, fp, exception_list });
    let level = match level {
        Ok(level) => level,
        Err(Refused::Depth | Refused::Memory) => {
            // SAFETY: pairs with the save_disable above.
            unsafe { ArchIrqGate::restore(flags); }
            return Err(STATUS_STACK_OVERFLOW);
        }
    };
    task.entry_top.store(top, Ordering::Release);
    // SAFETY: IRQs masked; `top` is the level stack this task just took.
    unsafe { publish(top as u64); }
    // SAFETY: IRQs masked, `frame` sits at the published top of the level's
    // own stack, `saved_sp` lives in the chain's fixed storage until the
    // level is popped below, and the caller holds no lock (Ctx above).
    unsafe { enter(&mut (*level).saved_sp, frame); }
    // Back on the waiting stack: the level is complete and off-CPU use.
    let done = task.nt_user_callbacks.lock().pop();
    // SAFETY: pairs with the save_disable above.
    unsafe { ArchIrqGate::restore(flags); }
    let done = done.ok_or(STATUS_INVALID_PARAMETER)?;
    crate::nt_callback_frame::restore_fp(&task, &done.fp);
    let _ = uaccess::put_user_u64(task.nt_teb() + TEB_EXCEPTION_LIST, done.exception_list);
    done.reply.ok_or(STATUS_INVALID_PARAMETER)
}

/// `NtCallbackReturn`: complete the newest level. Returns only when no
/// callback is active (`31fd§4`). # C: O(1); # Sleeps: no
pub(crate) fn callback_return(ret_ptr: u64, ret_len: u32, status: u32) -> u64 {
    let Some(task) = sched::live::current() else { return STATUS_NO_CALLBACK_ACTIVE; };
    // SAFETY: masked from here to the resume, which leaves this stack; the
    // waiting frame restores its own IRQ state.
    let flags = unsafe { ArchIrqGate::save_disable() };
    let resume = {
        let mut chain = task.nt_user_callbacks.lock();
        let base = task.kernel_stack.load(Ordering::Acquire);
        let after = chain.entry_top_after_return(base);
        chain.newest().map(|level| { level.reply = Some(Reply { status, ret_ptr, ret_len }); (level.saved_sp, after) })
    };
    let Some((saved_sp, after)) = resume else {
        // SAFETY: pairs with the save_disable above.
        unsafe { ArchIrqGate::restore(flags); }
        return STATUS_NO_CALLBACK_ACTIVE;
    };
    task.entry_top.store(after, Ordering::Release);
    // SAFETY: IRQs masked; `after` is the waiting level's (or base) stack,
    // `saved_sp` was parked by `enter` on this task and is resumed once.
    unsafe { publish(after as u64); resume_at(saved_sp) }
}

/// Return-to-user work on a level's entry frame, called by the arch enter
/// stub with IRQs masked; the result is the user return register.
/// # C: O(work); # Sleeps: yes
#[no_mangle]
extern "C" fn oxide_nt_callback_exit_work(frame: *mut UserRegs) -> u64 {
    // SAFETY: the stub passes the level's complete entry frame, owned by this
    // task until it enters user mode.
    unsafe { crate::exit_to_user::exit_to_user_mode_loop(frame, None, false) }
}

fn dispatcher(task: &Task) -> Option<u64> {
    let ntdll = crate::nt_loader_proc::module_base_by_name(task, b"ntdll.dll")?;
    crate::nt_loader_proc::resolve_exported_routine_by_name(task, ntdll, DISPATCHER)
}

#[cfg(target_arch = "x86_64")]
fn interrupted(regs: &UserRegs) -> Interrupted { Interrupted { pc: regs.rip, sp: regs.rsp, lr: 0 } }
#[cfg(target_arch = "aarch64")]
fn interrupted(regs: &UserRegs) -> Interrupted { Interrupted { pc: regs.elr_el1, sp: regs.sp_el0, lr: regs.x30 } }

/// The level's entry frame: a copy of the waiting frame with the entry
/// registers of `31fd§3`. # C: O(1)
fn build_frame(top: *mut u8, waiting: &UserRegs, pc: u64, usp: u64, args: [u64; 4], return_leg: u64) -> Option<*mut UserRegs> {
    let at = (top as usize).checked_sub(core::mem::size_of::<UserRegs>())? as *mut UserRegs;
    let mut frame = *waiting;
    #[cfg(target_arch = "x86_64")]
    {
        let _ = return_leg;
        frame.rip = pc; frame.rsp = usp;
        (frame.rcx, frame.rdx, frame.r8, frame.r9) = (args[0], args[1], args[2], args[3]);
        (frame.rbx, frame.r12, frame.r13, frame.r14, frame.r15) = (0, 0, 0, 0, 0);
        frame.rax = 0;
    }
    #[cfg(target_arch = "aarch64")]
    {
        frame.elr_el1 = pc; frame.sp_el0 = usp;
        frame.gp[..4].copy_from_slice(&args);
        frame.x30 = return_leg;
        frame.x19_x28 = [0; 10];
        frame.retval = args[0];
    }
    // SAFETY: `at` is the top `size_of::<UserRegs>()` bytes of a stack this
    // task exclusively owns and has not yet entered.
    unsafe { at.write(frame); }
    Some(at)
}

/// # SAFETY: see the arch `publish_entry_stack`.
unsafe fn publish(top: u64) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: forwarded caller contract.
    unsafe { hal_x86_64::publish_entry_stack(top) }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: forwarded caller contract.
    unsafe { hal_aarch64::publish_entry_stack(top) }
}

/// # SAFETY: see the arch `nt_callback_enter`.
unsafe fn enter(saved_sp: *mut u64, frame: *mut UserRegs) -> u64 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: forwarded caller contract.
    unsafe { hal_x86_64::nt_callback_enter(saved_sp, frame) }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: forwarded caller contract.
    unsafe { hal_aarch64::nt_callback_enter(saved_sp, frame) }
}

/// # SAFETY: see the arch `nt_callback_resume`.
unsafe fn resume_at(saved_sp: u64) -> ! {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: forwarded caller contract.
    unsafe { hal_x86_64::nt_callback_resume(saved_sp, 0) }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: forwarded caller contract.
    unsafe { hal_aarch64::nt_callback_resume(saved_sp, 0) }
}

/// Copy `len` result bytes the callback named, bounded by `max`.
/// # C: O(len)
pub(crate) fn read_reply(reply: &Reply, max: usize) -> Option<Vec<u8>> {
    let len = (reply.ret_len as usize).min(max);
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).ok()?;
    bytes.resize(len, 0);
    if len != 0 && uaccess::copy_from_user(&mut bytes, reply.ret_ptr).is_err() { return None; }
    Some(bytes)
}

/// A Unix library's `KeUserModeCallback(id, args, len, &ret_ptr, &ret_len)`
/// (`31fd§7`): one dispatcher level on the calling thread, its reply pointer
/// and length written back, its status answered. `None` for another query.
/// # C: O(len) plus the callback; # Sleeps: yes
/// # Ctx: NT syscall work fn, IRQs on, no lock held
pub(crate) fn unix_dispatch(call: syscall::nt::NtCall) -> Option<u64> {
    use syscall::nt_native_callback as abi;
    if call.service != syscall::nt::NtService::QueryVirtualMemory || call.args.a2 != abi::INFO_CLASS { return None; }
    let a = call.args;
    let Some(task) = sched::live::current().filter(|task| task.is_nt_personality()) else { return Some(abi::STATUS_INVALID_PARAMETER); };
    let admitted = {
        let state = task.nt_native_thread.lock();
        super::unix_admit::admit(a.a3, state.callbacks_ready(), state.system_thread())
    };
    let len = match admitted { Ok(len) => len, Err(status) => return Some(status) };
    let mut payload = Vec::new();
    if payload.try_reserve_exact(len).is_err() { return Some(abi::STATUS_STACK_OVERFLOW); }
    payload.resize(len, 0);
    if len != 0 && uaccess::copy_from_user(&mut payload, a.a1).is_err() { return Some(abi::STATUS_ACCESS_VIOLATION); }
    let reply = match call_with(Entry::Dispatcher { id: a.a0 as u32 }, &mut payload, |_, _| {}) {
        Ok(reply) => reply, Err(status) => return Some(status),
    };
    if uaccess::put_user_u64(a.a4, reply.ret_ptr).is_err() || uaccess::put_user_u32(a.a5, reply.ret_len).is_err() {
        return Some(abi::STATUS_ACCESS_VIOLATION);
    }
    Some(reply.status as u64)
}
