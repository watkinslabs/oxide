use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use sched::{Task, nt_native_thread::{Child, Phase}};
use syscall::nt_native_thread as abi;

pub(super) fn prepare(task: &Task, creator: u64, generation: u64, output: u64) -> u64 {
    let Ok(creator) = u32::try_from(creator) else { return abi::INVALID; };
    let Some(parent) = sched::registry::lookup(creator) else { return abi::INVALID; };
    if parent.tid == task.tid || !Arc::ptr_eq(&parent.thread_group, &task.thread_group)
        || task.clear_child_tid.load(Ordering::Acquire) == 0 || task.nt_native_thread.lock().child.is_some() {
        return abi::INVALID;
    }
    let request = match parent.nt_native_thread.lock().request {
        Some(request) if request.generation == generation && request.child.is_none() => request,
        _ => return abi::INVALID,
    };
    // SAFETY: current pthread owns this mm; the Arc pins its mappings during preparation.
    let Some(mm) = (unsafe { task.mm_ref() }).cloned() else { return abi::INVALID; };
    let stack = match mm.mmap_nt_region(
        vmm::MmapPlacement::AdvisoryAligned { hint: None, align: elf_load::nt_memory::ALLOCATION_GRANULARITY },
        request.stack_size as usize, vmm::VmaProt::empty(), vmm::VmaProt::READ | vmm::VmaProt::WRITE,
        vmm::VmaFlags::PRIVATE | vmm::VmaFlags::NT_RESERVED, vmm::VmaBacking::Anonymous,
        vmm::NtProtect::both(elf_load::nt_memory::protection::PAGE_READWRITE)) {
        Ok(stack) => stack, Err(_) => return abi::NO_MEMORY
    };
    let stack_limit = stack.as_u64() + request.stack_size - request.stack_commit;
    let stack_top = stack.as_u64() + request.stack_size;
    let mapped_commit = request.stack_commit.max(crate::nt_process_policy::NT_THREAD_START_COMMIT);
    let Some(commit_base) = hal::UserVirtAddr::new(stack.as_u64() + request.stack_size - mapped_commit) else { let _ = elf_load::nt_unmap::unmap_range(&mm, stack, request.stack_size as usize); return abi::NO_MEMORY; };
    if mm.commit_reserved(commit_base, mapped_commit as usize,
        vmm::VmaProt::READ | vmm::VmaProt::WRITE, elf_load::nt_memory::protection::PAGE_READWRITE).is_err() {
        let _ = elf_load::nt_unmap::unmap_range(&mm, stack, request.stack_size as usize); return abi::NO_MEMORY;
    }
    let teb = match elf_load::process_env::build_thread_teb_with_stack_reservation(
        sched::nt_cid::process_id(&parent.thread_group), sched::nt_cid::thread_id(task), parent.nt_peb(), stack_limit,
        stack_top, stack.as_u64(), &mm) {
        Ok(teb) => teb,
        Err(_) => { let _ = elf_load::nt_unmap::unmap_range(&mm, stack, request.stack_size as usize); return abi::NO_MEMORY; }
    };
    let rollback = || { let _ = elf_load::process_env::unmap_thread_teb(teb, &mm); let _ = elf_load::nt_unmap::unmap_range(&mm, stack, request.stack_size as usize); };
    // The loader owns TLS-vector initialization. Keep the field null while
    // the requested thread is suspended, matching a TEB queried before its
    // user-mode startup thunk has run.
    let tls_uninitialized = request.suspended
        || request.create_flags & crate::nt_thread_create_args::THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH != 0;
    if tls_uninitialized && uaccess::put_user_u64(teb.as_u64() + elf_load::process_env::TEB_TLS_POINTER_OFF as u64, 0).is_err() {
        rollback(); return abi::NO_MEMORY;
    }
    // The loader flags the creation asks for, as the direct path sets them.
    let loader = crate::nt_thread_create_args::teb_loader_flags(request.create_flags);
    if loader != 0 {
        let at = teb.as_u64() + crate::nt_thread_create_args::TEB_SAME_FLAGS_OFFSET;
        let word = uaccess::get_user_u16(at).map(|old| old | loader);
        if word.and_then(|word| uaccess::copy_to_user(at, &word.to_le_bytes())).is_err() { rollback(); return abi::NO_MEMORY; }
    }
    // Prepared: TEB, PEB, then the native start and parameter of a system thread (zero otherwise).
    let (native_start, native_parameter) = if request.system { (request.start, request.parameter) } else { (0, 0) };
    let words = [teb.as_u64(), parent.nt_peb(), native_start, native_parameter];
    if words.iter().enumerate().any(|(i, word)| output.checked_add(8 * i as u64)
        .is_none_or(|at| uaccess::put_user_u64(at, *word).is_err())) { rollback(); return abi::INVALID; }
    let mut parent_state = parent.nt_native_thread.lock();
    let Some(pending) = parent_state.request.as_mut().filter(|pending| pending.generation == generation && pending.child.is_none()) else {
        drop(parent_state); rollback(); return abi::INVALID;
    };
    pending.child = Some(task.tid);
    task.nt_native_thread.lock().child = Some(Child { creator, generation, phase: Phase::Preparing,
        stack: stack.as_u64(), size: request.stack_size, start: request.start, parameter: request.parameter,
        system: request.system });
    drop(parent_state);
    let _ = sched::nt_object::ThreadDesktop::inherit_thread(&parent, task);
    task.set_nt_peb(parent.nt_peb()); task.set_nt_teb(teb.as_u64()); task.set_nt_start_address(request.start);
    task.set_nt_personality(true);
    sched::initialize_current_process(task);
    abi::SUCCESS
}

pub(super) fn publish(parent: &Task) -> u64 {
    let Some(request) = parent.nt_native_thread.lock().request else { return abi::INVALID; };
    let Some(child) = request.child.and_then(sched::registry::lookup) else { return abi::INVALID; };
    if !Arc::ptr_eq(&parent.thread_group, &child.thread_group) { return abi::INVALID; }
    let state = child.nt_native_thread.lock();
    if !state.child.is_some_and(|c| c.creator == parent.tid && c.generation == request.generation && c.phase == Phase::Ready) {
        return abi::NOT_READY;
    }
    drop(state);
    // Before publication: the thread may freeze its own process at once.
    if crate::nt_thread_create_args::bypasses_process_freeze(request.create_flags) { child.nt_thread_info.bypass_process_suspend(); }
    let table = parent.thread_group.nt_handles();
    match crate::nt_thread_lifecycle::publish(&child, &table, request.access, request.suspended,
        |handle| if request.output == 0 {
            // A kernel-held creation: the creator hands the handle on.
            if let Some(pending) = parent.nt_native_thread.lock().request.as_mut() { pending.published = Some(handle.raw()); }
            Ok(())
        } else { uaccess::put_user_u64(request.output, u64::from(handle.raw())).map_err(|_| ()) },
        |child| { let _ = child.nt_native_thread.lock().advance(Phase::Ready, Phase::Published); },
        || crate::nt_thread_lifecycle::cancel_native_publication(&child)) {
        Ok(()) => {
            if !request.system { crate::nt_debug_object::report(&child, sched::nt_object::DebugData::CreateThread { start: request.start }); }
            abi::SUCCESS
        }
        Err(crate::nt_thread_lifecycle::PublishError::NoMemory) => abi::NO_MEMORY,
        Err(_) => abi::INVALID,
    }
}

pub(super) fn release(task: &Task) -> u64 {
    let mut state = task.nt_native_thread.lock();
    let Some(child) = state.child else { return abi::INVALID; };
    if child.phase == Phase::Running || state.resume.is_some() { return abi::INVALID; }
    // NTDLL's private pthread key borrows TEB until libc teardown completes.
    // Keep mappings owned by this Task until its terminal kernel exit hook.
    state.child.as_mut().unwrap().phase = Phase::Returning;
    abi::SUCCESS
}

/// Canonical do_exit hook after userspace pthread teardown, before mm release. # C: O(log N_vmas)
pub(crate) fn cleanup_at_exit(task: &Task) {
    // An exit ends a native start that never reached PE: its creator waits.
    task.nt_native_thread.finish_start();
    let Some(child) = task.nt_native_thread.lock().take_exiting_child() else { return; };
    // SAFETY: terminal task owns its mm until the canonical exit path drops it.
    let Some(mm) = (unsafe { task.mm_ref() }) else { return; };
    // The TEB's deallocation-stack word, read before the TEB goes: a fiber
    // switch moves it to the running fiber's stack.
    let deallocation = task.nt_teb().checked_add(elf_load::process_env::TEB_DEALLOCATION_STACK_OFF as u64)
        .and_then(|at| uaccess::get_user_u64(at).ok()).unwrap_or(child.stack);
    if let Some(teb) = hal::UserVirtAddr::new(task.nt_teb()) { let _ = elf_load::process_env::unmap_thread_teb(teb, mm); }
    match child.exit_stack(deallocation) {
        sched::nt_native_thread::ExitStack::Created { stack, size } => if let Some(stack) = hal::UserVirtAddr::new(stack) {
            let _ = elf_load::nt_unmap::unmap_range(&mm, stack, size as usize);
        },
        sched::nt_native_thread::ExitStack::Allocation(base) => { let _ = elf_load::nt_memory::free_virtual(mm, base, 0, elf_load::nt_memory::MEM_RELEASE); }
        sched::nt_native_thread::ExitStack::None => {}
    }
    // The mapping is gone, but a terminated thread object can remain visible
    // in a process snapshot while callers still hold its handle.  Keep the
    // address in the task metadata so ThreadBasicInformation and the
    // extended process record agree during that lifetime; no kernel path may
    // dereference it after the mapping has been unmapped.
    task.nt_creation_pending.store(false, Ordering::Release);
}

/// Queue native termination on its canonical Task; no process-fatal signal. # C: O(1)
pub(crate) fn request_termination(task: &Arc<Task>, status: u32) -> bool {
    let mut state = task.nt_native_thread.lock();
    if !state.request_termination(status) { return false; }
    drop(state);
    task.nt_suspend_count.store(0, Ordering::Release);
    // A target asleep in a wait must leave it: the kick ends the wait as the
    // terminated thread's waits end, and its return to user runs the request.
    let _ = sched::nt_native_thread::kick_termination(task);
    sched::preempt::resched::set_tsk_need_resched(task);
    // SAFETY: canonical Task Arc pins the native target during scheduler-owned wake.
    unsafe { let _ = sched::live::ttwu::try_to_wake_up(task.clone()); }
    sched::live::ttwu::resched_curr(task.cpu.load(Ordering::Acquire) as u32);
    true
}

/// Primary return-to-user hook, before NT suspension. # C: O(1)
pub(crate) unsafe fn exit_to_user(task: &Task, frame: *mut crate::arch_frame::UserRegs) -> Option<u64> {
    if frame.is_null() { return None; }
    let status = task.nt_native_thread.pending_termination()?;
    if !task.nt_native_thread.lock().termination_ready(true) { return None; }
    // SAFETY: return-to-user owns this live frame and the current Task's mm.
    let pe_pc = unsafe {
        #[cfg(target_arch = "x86_64")]
        let pc = (*frame).rip;
        #[cfg(target_arch = "aarch64")]
        let pc = (*frame).elr_el1;
        task.mm_ref().is_some_and(|mm| elf_load::pe_modules::find(mm.root_pa(), pc).is_some())
    };
    if !task.nt_native_thread.lock().termination_ready(pe_pc) { return None; }
    // SAFETY: primary return-to-user owner supplies its actual live IRQ/syscall frame.
    Some(unsafe { super::context::return_native_at(task, status, frame) })
}
