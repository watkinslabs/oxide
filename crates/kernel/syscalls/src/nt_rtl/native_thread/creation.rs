use sched::{Task, nt_callback::{Registration, RegistrationKind}, nt_native_thread::Request};
use syscall::nt_native_thread as abi;

pub(super) fn register(task: &Task, entry: u64, return_entry: u64, pe_return: u64, version: u64) -> u64 {
    if version != abi::VERSION || !task.is_nt_personality() { return abi::INVALID; }
    // SAFETY: running task pins its address space through callback registration.
    let Some(mm) = (unsafe { task.mm_ref() }) else { return abi::INVALID; };
    for address in [entry, return_entry, pe_return] {
        let Some(address) = hal::UserVirtAddr::new(address) else { return abi::INVALID; };
        if !mm.find_vma(address).is_some_and(|vma| vma.prot.contains(vmm::VmaProt::EXEC)) { return abi::INVALID; }
    }
    let mut registrations = task.thread_group.nt_callbacks.lock();
    if registrations.iter().any(|r| matches!(r.kind, RegistrationKind::NativeThreadFactory { .. })) { return abi::INVALID; }
    registrations.push(Registration { token: 0, callback: entry, context: 0,
        kind: RegistrationKind::NativeThreadFactory { return_entry, pe_return } });
    abi::SUCCESS
}

pub(crate) fn factory(task: &Task) -> Option<(u64, u64, u64)> {
    task.thread_group.nt_callbacks.lock().iter().find_map(|entry| match entry.kind {
        RegistrationKind::NativeThreadFactory { return_entry, pe_return } => Some((entry.callback, return_entry, pe_return)),
        _ => None,
    })
}

/// Whether native helpers may run on `task`: a Running native attachment,
/// or the initial Task once the factory is registered. # C: O(registrations)
pub(crate) fn native_ready(task: &Task) -> bool {
    let attached = match task.nt_native_thread.lock().child {
        Some(child) => child.phase == sched::nt_native_thread::Phase::Running,
        None => task.tid == task.tgid.load(core::sync::atomic::Ordering::Acquire),
    };
    attached && factory(task).is_some()
}

/// One creation through the registered factory. A `system` thread runs the
/// native routine `start` on its own pthread and never enters PE (`31n§2`).
/// The handle is written at `output`, or with `output` zero handed back.
/// # C: O(1) plus the factory callback; # Sleeps: yes
pub(crate) fn begin(task: &Task, output: u64, start: u64, parameter: u64, stack: crate::nt_process_policy::ThreadStack, suspended: bool,
    access: u32, system: bool, create_flags: u32) -> (u64, Option<u32>) {
    let Some((entry, return_entry, _)) = factory(task) else { return (abi::NOT_READY, None); };
    let generation = {
        let mut state = task.nt_native_thread.lock();
        if state.request.is_some() { return (abi::INVALID, None); }
        let Some(generation) = state.generation.checked_add(1) else { return (abi::INVALID, None); };
        state.generation = generation;
        state.request = Some(Request { generation, output, start, parameter, stack_size: stack.reserve, stack_commit: stack.commit, suspended, child: None, access, system, create_flags, published: None });
        generation
    };
    let request = abi::FactoryRequest { creator: task.tid as u64, generation };
    let status = super::context::factory(entry, return_entry, request);
    let request = task.nt_native_thread.lock().request.take();
    // Creation completes with the thread at its start entry, as the
    // reference's does: its context is then its startup record, and a
    // suspended one waits there. The child ends its native start at ENTER,
    // or by exiting.
    if status == abi::SUCCESS {
        if let Some(child) = request.and_then(|request| request.child).and_then(sched::registry::lookup) {
            // SAFETY: process context of the creating service, no lock held.
            // A fatal signal ends the wait; the creator is dying, the thread
            // and its handle stand.
            let _ = unsafe { child.nt_native_thread.wait_started() };
        }
    }
    (status, request.and_then(|request| request.published))
}

/// `PsCreateSystemThread`: a running NT thread of the calling process whose
/// body is the native routine `start(parameter)`. The handle carries
/// `access` mapped like `NtCreateThreadEx`'s; the thread is never suspended
/// at creation. # C: O(1) plus the factory callback; # Sleeps: yes
pub(crate) fn create_system(task: &Task, output: u64, start: u64, parameter: u64, access: u32) -> u64 {
    if !task.is_nt_personality() || output == 0 || hal::UserVirtAddr::new(start).is_none() { return abi::INVALID; }
    let Some(stack) = crate::nt_process_policy::thread_stack_layout(0, 0, crate::nt_info::image_stack(task)) else { return abi::INVALID; };
    begin(task, output, start, parameter, stack, false, crate::nt_thread_create_args::granted_access(access), true, 0).0
}
