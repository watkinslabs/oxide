//! Native NT thread and process construction, kept separate from Linux spawn
//! paths; the identity each inherits is fork's (`spawn/inherit.rs`).

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::task::dup;
use crate::Task;
use vmm::AddressSpace;

use super::spawn::{arm_user_entry, new_user_task_unpublished, inherit, SpawnError};

/// Build an unpublished NT thread sharing the caller's process group/address space.
/// It enters user mode at `entry_va` on `user_sp` with `argument` in the first
/// argument register; `start_address` is the start routine the thread reports.
/// Publication remains with the caller so output-handle faults can discard it safely.
/// # SAFETY: caller is the running NT task; mm, entry, and stack belong to it.
/// # C: O(N_seccomp_filters + N_landlock_rules)
pub unsafe fn new_nt_thread_unpublished(
    tid: u32, entry_va: u64, user_sp: u64, argument: u64, start_address: u64, teb: u64, mm: Arc<AddressSpace>,
    group: Arc<crate::thread_group::ThreadGroup>,
) -> Result<Arc<Task>, SpawnError> {
    // SAFETY: caller guarantees allocator/HAL state and keeps the task unpublished.
    let mut task = unsafe { new_user_task_unpublished(tid, 0, 0, "nt-thread", mm)? };
    let child = dup::unique_mut(&mut task);
    child.join_thread_group(group);
    inherit::inherit_from_parent(child);
    if let Some(parent) = crate::live::current() {
        child.tgid.store(parent.tgid.load(Ordering::Acquire), Ordering::Release);
        child.security.vtgid.store(parent.security.vtgid.load(Ordering::Acquire), Ordering::Release);
        child.set_nt_personality(true);
        child.set_nt_peb(parent.nt_peb());
    }
    crate::nt::initialize_new_thread(child);
    child.set_nt_teb(teb);
    child.set_nt_start_address(start_address);
    // SAFETY: task remains unpublished and entry/stack belong to its mm.
    unsafe { arm_user_entry(child, entry_va, user_sp); }
    // SAFETY: synthetic user frame was just created on this unpublished kernel stack.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ctx = child.arch_ctx_ptr::<hal_x86_64::ContextX86_64>();
        let regs = ((*ctx).rsp + core::mem::size_of::<u64>() as u64) as *mut hal_x86_64::PtRegs;
        (*regs).rcx = argument;
        (*ctx).gs_base = teb;
        #[cfg(feature = "debug-faultdiag")]
        {
            klog::write_raw(b"[WINDOWS-PE-THREAD-CONTEXT] tid=");
            klog::write_dec_u64(tid as u64);
            klog::write_raw(b" rip=");
            klog::write_hex_u64((*regs).rip);
            klog::write_raw(b" rsp=");
            klog::write_hex_u64((*regs).rsp);
            klog::write_raw(b" rcx=");
            klog::write_hex_u64((*regs).rcx);
            klog::write_raw(b" gs=");
            klog::write_hex_u64((*ctx).gs_base);
            klog::write_raw(b"\n");
        }
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: child is unpublished and its context is exclusively initialized here.
    unsafe {
        let ctx = child.arch_ctx_ptr::<hal_aarch64::ContextAArch64>();
        let regs = (*ctx).sp as *mut hal_aarch64::SvcFrame;
        (*regs).gp[0] = argument;
        (*regs).retval = argument;
        (*regs).x18_x29[0] = teb;
    }
    Ok(task)
}

/// Build an unpublished NT process task created by the running task: a
/// fork-then-exec of its creator (`31e§2`), so it carries the creator's
/// credentials and confinement exactly as a fork child does; the image's exec
/// credential transition is the caller's. Without a running creator (boot) it
/// keeps the `Task::new_user` defaults, as fork does.
/// # SAFETY: same preconditions as [`new_user_task_unpublished`].
/// # C: O(stack_size + N_seccomp_filters + N_landlock_rules)
/// # Ctx: process
pub unsafe fn new_nt_process_unpublished(tid: u32, name: &'static str, mm: Arc<AddressSpace>) -> Result<Arc<Task>, SpawnError> {
    // SAFETY: forwarded caller contract; the task stays unpublished.
    let mut task = unsafe { new_user_task_unpublished(tid, 0, 0, name, mm)? };
    if let Some(creator) = crate::live::current() { inherit::inherit_identity(dup::unique_mut(&mut task), creator); }
    Ok(task)
}
