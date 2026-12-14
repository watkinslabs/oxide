//! Thread creation executor: the eleven-argument record (`nt_thread_create_args`)
//! admitted, the thread built and published, then the caller's attribute list
//! answered from the published thread.
use syscall::{nt::{NtCall, NtService}, SyscallArgs};
use crate::nt_dispatch::{stack_argument, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY};
use crate::nt_thread_create_args::{self as abi, Args, AttributeAction};

/// Declared position of the first argument passed in the caller's frame.
const FIRST_FRAME_ARG: usize = 6;
/// Thread information class carrying a group affinity.
const THREAD_GROUP_INFORMATION: u64 = 30;
const GROUP_AFFINITY_BYTES: u64 = 16;

/// The full record: six argument slots and the five frame words after them.
/// A frame word the caller never wrote reads as zero. # C: O(1) plus five frame reads
fn record(args: SyscallArgs) -> Args {
    let mut frame = [0u64; 5];
    for (index, word) in frame.iter_mut().enumerate() { *word = stack_argument(FIRST_FRAME_ARG + index).unwrap_or(0); }
    abi::args([args.a0, args.a1, args.a2, args.a3, args.a4, args.a5], frame)
}

/// Create one thread, in the calling process or, for another process's
/// handle carrying `PROCESS_CREATE_THREAD`, in that process: there one of
/// its own threads creates it (`nt_thread_remote`) and the handle, with
/// every thread right, is moved to the caller. A handle naming the caller's
/// own process creates as that request would, every right too.
/// # C: O(log N_vmas) plus attribute list; # Sleeps: yes
pub(crate) fn create(cur: &sched::Task, table: &sched::nt_object::NtHandleTable, args: SyscallArgs) -> u64 {
    let a = record(args);
    if abi::zero_bits_refused(a.zero_bits) { return abi::STATUS_INVALID_PARAMETER_3; }
    if a.start == 0 || a.handle == 0 { return STATUS_INVALID_PARAMETER; }
    let status = if a.process == u64::MAX {
        match spawn(cur, table, &a) { Ok(_) => abi::STATUS_SUCCESS, Err(status) => status }
    } else {
        let target = match crate::nt_process_handles::process_task(a.process, table, crate::nt_process_handles::PROCESS_CREATE_THREAD) {
            Ok(target) => target, Err(status) => return status,
        };
        match crate::nt_thread_remote::create(cur, table, &target, &a) {
            Ok(handle) => if uaccess::put_user_u64(a.handle, u64::from(handle.raw())).is_err() {
                let _ = table.close(handle);
                abi::STATUS_ACCESS_VIOLATION
            } else { abi::STATUS_SUCCESS },
            Err(status) => status,
        }
    };
    if status != abi::STATUS_SUCCESS || a.attribute_list == 0 { return status; }
    let status = answer_attributes(table, &a);
    if status != abi::STATUS_SUCCESS {
        // A refused attribute fails the creation: the thread it named goes.
        let handle = uaccess::get_user_u64(a.handle).unwrap_or(0);
        let _ = crate::nt_dispatch::dispatch(NtCall { service: NtService::TerminateThread, args: SyscallArgs { a0: handle, a1: status, a2: 0, a3: 0, a4: 0, a5: 0 } });
        let _ = crate::nt_dispatch::dispatch(NtCall { service: NtService::Close, args: SyscallArgs { a0: handle, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 } });
    }
    status
}

/// Create one thread of the calling process. Its handle is written at
/// `a.handle`, or, with `a.handle` zero, returned for the kernel to hand on.
/// A descriptor the object attributes name is stored on the thread.
/// # C: O(log N_vmas); # Sleeps: yes
pub(crate) fn spawn(cur: &sched::Task, table: &sched::nt_object::NtHandleTable, a: &Args) -> Result<Option<u32>, u64> {
    if hal::UserVirtAddr::new(a.start).is_none() { return Err(STATUS_INVALID_PARAMETER); }
    let sd = crate::nt_named_object::read_attributes(a.attributes).and_then(crate::nt_named_object::creation_descriptor)?;
    let published = spawn_thread(cur, table, a)?;
    let hidden = abi::hidden_from_debugger(a.flags);
    if sd.is_some() || hidden {
        let raw = match published { Some(raw) => raw, None => uaccess::get_user_u64(a.handle).map_err(|_| abi::STATUS_ACCESS_VIOLATION)? as u32 };
        if let Some(child) = table.get(sched::nt_object::NtHandle::from_raw(raw), 0).and_then(|object| object.task()) {
            if let Some(sd) = sd.as_ref() {
                child.nt_security.store(sd, crate::nt_named_create::ALL_PARTS, Some(&sched::nt_object::process_token(cur).subject()));
            }
            if hidden { child.nt_thread_info.hide_from_debugger(); }
        }
    }
    Ok(published)
}

fn spawn_thread(cur: &sched::Task, table: &sched::nt_object::NtHandleTable, a: &Args) -> Result<Option<u32>, u64> {
    #[cfg(feature = "debug-faultdiag")]
    {
        klog::write_raw(b"[WINDOWS-PE-THREAD-CREATE] start=");
        klog::write_hex_u64(a.start);
        klog::write_raw(b" parameter=");
        klog::write_hex_u64(a.parameter);
        klog::write_raw(b"\n");
    }
    let Some(stack) = crate::nt_process_policy::thread_stack_layout(a.stack_reserve, a.stack_commit, crate::nt_info::image_stack(cur)) else { return Err(STATUS_INVALID_PARAMETER); };
    let suspended = abi::starts_suspended(a.flags);
    // Every thread starts through the runtime's entries (`nt_thread_start`);
    // a process that recorded none starts no thread on either path.
    let runtime = cur.thread_group.nt_thread_start();
    if runtime.is_none() { return Err(STATUS_INVALID_PARAMETER); }
    if crate::nt_native_thread::factory(cur).is_some() {
        let (status, published) = crate::nt_native_thread::begin(cur, a.handle, a.start, a.parameter, stack, suspended,
            abi::granted_access(a.desired_access), false, a.flags);
        return if status == abi::STATUS_SUCCESS { Ok(published) } else { Err(status) };
    }
    // SAFETY: the running NT task owns this address-space slot;
    // the clone pins it while the unpublished child is prepared.
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return Err(STATUS_INVALID_PARAMETER); };
    let stack_base = match mm.mmap_nt_region(
        vmm::MmapPlacement::AdvisoryAligned { hint: None, align: elf_load::nt_memory::ALLOCATION_GRANULARITY },
        stack.reserve as usize, vmm::VmaProt::empty(), vmm::VmaProt::READ | vmm::VmaProt::WRITE,
        vmm::VmaFlags::PRIVATE | vmm::VmaFlags::NT_RESERVED, vmm::VmaBacking::Anonymous,
        vmm::NtProtect::both(elf_load::nt_memory::protection::PAGE_READWRITE)) {
        Ok(stack) => stack, Err(_) => return Err(STATUS_NO_MEMORY),
    };
    let stack_limit = stack_base.as_u64() + stack.reserve - stack.commit;
    let stack_top = stack_base.as_u64().checked_add(stack.reserve).unwrap_or(0) & !0xf;
    let mapped_commit = stack.commit.max(crate::nt_process_policy::NT_THREAD_START_COMMIT);
    let commit_base = hal::UserVirtAddr::new(stack_base.as_u64() + stack.reserve - mapped_commit).unwrap();
    if mm.commit_reserved(commit_base, mapped_commit as usize,
        vmm::VmaProt::READ | vmm::VmaProt::WRITE, elf_load::nt_memory::protection::PAGE_READWRITE).is_err() {
        let _ = elf_load::nt_unmap::unmap_range(&mm, stack_base, stack.reserve as usize);
        return Err(STATUS_NO_MEMORY);
    }
    let started = match crate::nt_thread_start::entry(runtime, a.start, a.parameter, stack_base.as_u64(), stack_top) {
        Ok(started) => started,
        Err(status) => { let _ = elf_load::nt_unmap::unmap_range(&mm, stack_base, stack.reserve as usize); return Err(status); }
    };
    let tid = sched::live::next_tid();
    // The TEB carries the thread's NT client id, reserved before the task
    // exists and bound to it below (`31f§4`).
    let Some(client) = sched::nt_cid::reserve() else { let _ = elf_load::nt_unmap::unmap_range(&mm, stack_base, stack.reserve as usize); return Err(STATUS_NO_MEMORY); };
    let teb = match elf_load::process_env::build_thread_teb_with_stack_reservation(
        sched::nt_cid::process_id(&cur.thread_group), client.id(),
        cur.nt_peb(), stack_limit, stack_top, stack_base.as_u64(), &mm) {
        Ok(teb) => teb.as_u64(),
        Err(_) => { let _ = elf_load::nt_unmap::unmap_range(&mm, stack_base, stack.reserve as usize); return Err(STATUS_NO_MEMORY); }
    };
    let undo = || {
        if let Some(teb) = hal::UserVirtAddr::new(teb) { let _ = elf_load::process_env::unmap_thread_teb(teb, &mm); }
        let _ = elf_load::nt_unmap::unmap_range(&mm, stack_base, stack.reserve as usize);
    };
    let loader = abi::teb_loader_flags(a.flags);
    if loader != 0 {
        let at = teb + abi::TEB_SAME_FLAGS_OFFSET;
        let word = uaccess::get_user_u16(at).map(|old| old | loader);
        if word.and_then(|word| uaccess::copy_to_user(at, &word.to_le_bytes())).is_err() { undo(); return Err(STATUS_NO_MEMORY); }
    }
    // A suspended thread has a TEB, but its loader has not initialized the
    // TLS vector yet. The first user-mode startup path fills this slot before
    // the thread is resumed; exposing the process-arena address here makes a
    // suspended ThreadBasicInformation query observe post-start state.
    let tls_uninitialized = suspended || a.flags & abi::THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH != 0;
    if tls_uninitialized && uaccess::put_user_u64(teb + elf_load::process_env::TEB_TLS_POINTER_OFF as u64, 0).is_err() {
        undo(); return Err(STATUS_NO_MEMORY);
    }
    // The record the thunk resumes lives on the child's own stack, in the
    // address space the creator shares with it.
    if uaccess::copy_to_user(started.context, &started.image[..]).is_err() { undo(); return Err(STATUS_NO_MEMORY); }
    // SAFETY: the thunk and stack are mapped in the pinned current mm;
    // the returned task is unpublished and not yet runnable.
    let child = match unsafe { sched::live::new_nt_thread_unpublished(
        tid, started.pc, started.stack_pointer, started.context, a.start, teb, mm.clone(), cur.thread_group.clone()) } {
        Ok(child) => child,
        Err(_) => { undo(); return Err(STATUS_NO_MEMORY); }
    };
    client.bind_thread(&child);
    // Before publication: the thread may freeze its own process at once.
    if abi::bypasses_process_freeze(a.flags) { child.nt_thread_info.bypass_process_suspend(); }
    let published = core::cell::Cell::new(None);
    let result = crate::nt_thread_lifecycle::publish(
        &child, table, abi::granted_access(a.desired_access), suspended,
        |native| if a.handle == 0 { published.set(Some(native.raw())); Ok(()) }
            else { uaccess::put_user_u64(a.handle, u64::from(native.raw())).map_err(|_| ()) },
        sched::live::publish_new_task,
        undo,
    );
    if let Err(error) = result {
        return Err(match error {
            crate::nt_thread_lifecycle::PublishError::NoMemory => STATUS_NO_MEMORY,
            crate::nt_thread_lifecycle::PublishError::Writeback => STATUS_INVALID_PARAMETER,
        });
    }
    crate::nt_debug_object::report(&child, sched::nt_object::DebugData::CreateThread { start: a.start });
    sched::live::nt_suspend::resume_task(&child);
    Ok(published.get())
}

/// Answer the caller's attribute list from the thread its handle now names.
/// # C: O(attributes); # Sleeps: yes
fn answer_attributes(table: &sched::nt_object::NtHandleTable, a: &Args) -> u64 {
    let Ok(handle) = uaccess::get_user_u64(a.handle) else { return abi::STATUS_ACCESS_VIOLATION; };
    let Some(thread) = u32::try_from(handle).ok().map(sched::nt_object::NtHandle::from_raw)
        .and_then(|native| table.get(native, 0)).and_then(|object| object.task()) else { return STATUS_INVALID_PARAMETER; };
    let Ok(total) = uaccess::get_user_u64(a.attribute_list) else { return abi::STATUS_ACCESS_VIOLATION; };
    for index in 0..abi::attribute_count(total) {
        let Some(at) = abi::attribute_address(a.attribute_list, index) else { return abi::STATUS_ACCESS_VIOLATION; };
        let mut words = [0u64; 4];
        for (slot, word) in words.iter_mut().enumerate() {
            let Ok(value) = uaccess::get_user_u64(at + slot as u64 * 8) else { return abi::STATUS_ACCESS_VIOLATION; };
            *word = value;
        }
        let record = abi::Attribute { attribute: words[0], size: words[1], value: words[2], return_length: words[3] };
        let bytes = match abi::attribute_action(record) {
            AttributeAction::ClientId { bytes } => {
                let id = abi::client_id_bytes(u64::from(sched::nt_cid::process_id(&thread.thread_group)), u64::from(sched::nt_cid::thread_id(&thread)));
                if uaccess::copy_to_user(record.value, &id[..bytes as usize]).is_err() { return abi::STATUS_ACCESS_VIOLATION; }
                bytes
            }
            AttributeAction::TebAddress { bytes } => {
                let teb = thread.nt_teb().to_le_bytes();
                if uaccess::copy_to_user(record.value, &teb[..bytes as usize]).is_err() { return abi::STATUS_ACCESS_VIOLATION; }
                bytes
            }
            AttributeAction::GroupAffinity => {
                let status = crate::nt_dispatch::dispatch(NtCall { service: NtService::SetInformationThread,
                    args: SyscallArgs { a0: handle, a1: THREAD_GROUP_INFORMATION, a2: record.value, a3: GROUP_AFFINITY_BYTES, a4: 0, a5: 0 } });
                if status != abi::STATUS_SUCCESS { return status; }
                continue;
            }
            AttributeAction::Ignore => continue,
        };
        if record.return_length != 0 && uaccess::put_user_u64(record.return_length, bytes).is_err() { return abi::STATUS_ACCESS_VIOLATION; }
    }
    abi::STATUS_SUCCESS
}
