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

/// Create one thread in the calling process. # C: O(log N_vmas) plus attribute list; # Sleeps: yes
pub(crate) fn create(cur: &sched::Task, table: &sched::nt_object::NtHandleTable, args: SyscallArgs) -> u64 {
    let a = record(args);
    if abi::zero_bits_refused(a.zero_bits) { return abi::STATUS_INVALID_PARAMETER_3; }
    if !crate::nt_process_handles::permits_current_process(a.process, cur, crate::nt_process_handles::PROCESS_CREATE_THREAD)
        || a.start == 0 || a.handle == 0 { return STATUS_INVALID_PARAMETER; }
    let status = spawn(cur, table, &a);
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

fn spawn(cur: &sched::Task, table: &sched::nt_object::NtHandleTable, a: &Args) -> u64 {
    if hal::UserVirtAddr::new(a.start).is_none() { return STATUS_INVALID_PARAMETER; }
    #[cfg(feature = "debug-faultdiag")]
    {
        klog::write_raw(b"[WINDOWS-PE-THREAD-CREATE] start=");
        klog::write_hex_u64(a.start);
        klog::write_raw(b" parameter=");
        klog::write_hex_u64(a.parameter);
        klog::write_raw(b"\n");
    }
    let Some(stack_size) = crate::nt_process_policy::thread_stack_size(abi::stack_request(a)) else { return STATUS_INVALID_PARAMETER; };
    let suspended = abi::starts_suspended(a.flags);
    // Every thread starts through the runtime's entries (`nt_thread_start`);
    // a process that recorded none starts no thread on either path.
    let runtime = cur.thread_group.nt_thread_start();
    if runtime.is_none() { return STATUS_INVALID_PARAMETER; }
    if crate::nt_native_thread::factory(cur).is_some() {
        return crate::nt_native_thread::begin(cur, a.handle, a.start, a.parameter, stack_size, suspended,
            abi::granted_access(a.desired_access), false);
    }
    // SAFETY: the running NT task owns this address-space slot;
    // the clone pins it while the unpublished child is prepared.
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return STATUS_INVALID_PARAMETER; };
    let stack = match mm.mmap(None, stack_size as usize, vmm::VmaProt::READ | vmm::VmaProt::WRITE,
        vmm::VmaFlags::PRIVATE, vmm::VmaBacking::Anonymous, false) {
        Ok(stack) => stack, Err(_) => return STATUS_NO_MEMORY,
    };
    let stack_top = stack.as_u64().checked_add(stack_size).unwrap_or(0) & !0xf;
    let started = match crate::nt_thread_start::entry(runtime, a.start, a.parameter, stack.as_u64(), stack_top) {
        Ok(started) => started,
        Err(status) => { let _ = elf_load::nt_unmap::unmap_range(&mm, stack, stack_size as usize); return status; }
    };
    let tid = sched::live::next_tid();
    let teb = match elf_load::process_env::build_thread_teb_with_stack(
        cur.tgid.load(core::sync::atomic::Ordering::Acquire), tid,
        cur.nt_peb(), stack.as_u64(), stack_top, &mm) {
        Ok(teb) => teb.as_u64(),
        Err(_) => { let _ = elf_load::nt_unmap::unmap_range(&mm, stack, stack_size as usize); return STATUS_NO_MEMORY; }
    };
    let undo = || {
        if let Some(teb) = hal::UserVirtAddr::new(teb) { let _ = elf_load::process_env::unmap_thread_teb(teb, &mm); }
        let _ = elf_load::nt_unmap::unmap_range(&mm, stack, stack_size as usize);
    };
    let loader = abi::teb_loader_flags(a.flags);
    if loader != 0 {
        let at = teb + abi::TEB_SAME_FLAGS_OFFSET;
        let word = uaccess::get_user_u16(at).map(|old| old | loader);
        if word.and_then(|word| uaccess::copy_to_user(at, &word.to_le_bytes())).is_err() { undo(); return STATUS_NO_MEMORY; }
    }
    // The record the thunk resumes lives on the child's own stack, in the
    // address space the creator shares with it.
    if uaccess::copy_to_user(started.context, &started.image[..]).is_err() { undo(); return STATUS_NO_MEMORY; }
    // SAFETY: the thunk and stack are mapped in the pinned current mm;
    // the returned task is unpublished and not yet runnable.
    let child = match unsafe { sched::live::new_nt_thread_unpublished(
        tid, started.pc, started.stack_pointer, started.context, a.start, teb, mm.clone(), cur.thread_group.clone()) } {
        Ok(child) => child,
        Err(_) => { undo(); return STATUS_NO_MEMORY; }
    };
    let result = crate::nt_thread_lifecycle::publish(
        &child, table, abi::granted_access(a.desired_access), suspended,
        |native| uaccess::put_user_u64(a.handle, u64::from(native.raw())).map_err(|_| ()),
        sched::live::publish_new_task,
        undo,
    );
    if let Err(error) = result {
        return match error {
            crate::nt_thread_lifecycle::PublishError::NoMemory => STATUS_NO_MEMORY,
            crate::nt_thread_lifecycle::PublishError::Writeback => STATUS_INVALID_PARAMETER,
        };
    }
    sched::live::nt_suspend::resume_task(&child);
    abi::STATUS_SUCCESS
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
                let id = abi::client_id_bytes(thread.tgid.load(core::sync::atomic::Ordering::Acquire) as u64, thread.tid as u64);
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
