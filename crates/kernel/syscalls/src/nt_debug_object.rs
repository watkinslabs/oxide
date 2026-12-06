//! Debug objects: the services a debugger uses, and the state changes a
//! debugged process reports (`sched::nt_object::debug` owns the queues).
//!
//! Services: create, attach to a running process (its startup state
//! queued as if it had just started), detach, take an event, continue one,
//! set the kill-on-close flag. Reports: process start (its image, its
//! loaded images, its other threads), thread start and exit, image map and
//! unmap, and exceptions, which the faulting thread waits on. A debugged
//! process's PEB says so (`BeingDebugged`).

#![cfg(target_os = "oxide-kernel")]

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use sched::{nt_object::{self as obj, DebugData, DebugEffects, NtDebugObject, NtHandleTable, NtObjectType}, Task};
use syscall::nt::{NtCall, NtService};
use crate::nt_debug_record::{self as record, Change};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_TIMEOUT: u64 = 0x0000_0102;
const STATUS_WAIT_0: u64 = 0;
const DEBUG_READ_EVENT: u32 = 0x0001;
const DEBUG_PROCESS_ASSIGN: u32 = 0x0002;
const DEBUG_SET_INFORMATION: u32 = 0x0004;
/// Rights `NtDebugActiveProcess` and `NtRemoveProcessDebug` need on the process.
const DEBUG_PROCESS_RIGHTS: u32 = 0x0010 | 0x0020 | 0x0800;
/// Offset of `BeingDebugged` in the PEB.
const PEB_BEING_DEBUGGED: u64 = 2;
const CURRENT_PROCESS: u64 = u64::MAX;

/// Answer a debug service; `None` for any other call. # C: O(service)
pub fn dispatch(call: NtCall) -> Option<u64> {
    let a = call.args;
    let service = call.service;
    if !matches!(service, NtService::NtCreateDebugObject | NtService::NtDebugActiveProcess | NtService::NtRemoveProcessDebug
        | NtService::NtWaitForDebugEvent | NtService::NtDebugContinue | NtService::SetInformationDebugObject) { return None; }
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    Some(match service {
        NtService::NtCreateDebugObject => create(cur, a.a0, a.a1 as u32, a.a2, a.a3 as u32),
        NtService::NtDebugActiveProcess => attach_or_detach(cur, a.a0, a.a1, true),
        NtService::NtRemoveProcessDebug => attach_or_detach(cur, a.a0, a.a1, false),
        NtService::NtWaitForDebugEvent => wait(cur, a.a0, a.a1, a.a2, a.a3),
        NtService::NtDebugContinue => continue_event(cur, a.a0, a.a1, a.a2 as u32),
        _ => set_information(cur, a.a0, a.a1 as u32, a.a2, a.a3 as u32, a.a4),
    })
}

fn debug_handle(cur: &Task, raw: u64, access: u32) -> Result<Arc<NtDebugObject>, u64> {
    crate::nt_job::resolve(cur.thread_group.nt_handles(), raw, NtObjectType::DebugObject, access)?.debug().ok_or(STATUS_INVALID_HANDLE)
}

fn create(cur: &Task, out: u64, access: u32, attributes: u64, flags: u32) -> u64 {
    if uaccess::put_user_u64(out, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
    if flags & !obj::DEBUG_KILL_ON_CLOSE != 0 { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    crate::nt_named_object::create(table, attributes, out, table.new_debug_object(flags), access)
}

/// Set `group`'s PEB `BeingDebugged` byte. # C: O(1)
pub(crate) fn set_being_debugged(group: &sched::thread_group::ThreadGroup, debugged: bool) {
    let Some(leader) = group.leader_task() else { return; };
    let Some(mm) = leader.clone_mm() else { return; };
    let peb = leader.nt_peb();
    if peb != 0 { let _ = crate::nt_process_memory::write_remote(&mm, peb + PEB_BEING_DEBUGGED, &[u8::from(debugged)]); }
}

fn attach_or_detach(cur: &Task, process: u64, debug: u64, attach: bool) -> u64 {
    let target = if process == CURRENT_PROCESS { cur.thread_group.leader_task().ok_or(STATUS_INVALID_HANDLE) }
        else { crate::nt_process_handles::process_task(process, cur.thread_group.nt_handles(), DEBUG_PROCESS_RIGHTS) };
    let target = match target { Ok(target) => target, Err(status) => return status };
    let object = match debug_handle(cur, debug, DEBUG_PROCESS_ASSIGN) { Ok(object) => object, Err(status) => return status };
    let group = Arc::clone(&target.thread_group);
    if !attach {
        let mut effects = DebugEffects::default();
        effects.suspend.push(Arc::clone(&group));
        if obj::debug_detach(&group, &object, &mut effects).is_err() { return STATUS_ACCESS_DENIED; }
        set_being_debugged(&group, false);
        effects.resume.push(group);
        effects.apply();
        return STATUS_SUCCESS;
    }
    // A process cannot debug itself, nor one with no thread running.
    if Arc::ptr_eq(&group, &cur.thread_group) || sched::live::nt_suspend::process_members(target.tgid.load(Ordering::Acquire)).is_empty() {
        return STATUS_ACCESS_DENIED;
    }
    if obj::debug_attach(&group, &object).is_err() { return STATUS_ACCESS_DENIED; }
    set_being_debugged(&group, true);
    startup_events(&group);
    STATUS_SUCCESS
}

/// Queue a process's startup state on its debug object: its image from its
/// first thread, the images loaded with it, then each other thread.
/// # C: O(N_threads + N_modules)
pub(crate) fn startup_events(group: &sched::thread_group::ThreadGroup) {
    let Some(leader) = group.leader_task() else { return; };
    let Some(mm) = leader.clone_mm() else { return; };
    let members = sched::live::nt_suspend::process_members(leader.tgid.load(Ordering::Acquire));
    let Some(first) = members.first().cloned() else { return; };
    // Each image's event carries the file it was read from, which the
    // debugger receives as a new read handle.
    let modules: Vec<(u64, Option<vfs::FileRef>)> = elf_load::pe_modules::with_modules(mm.root_pa(),
        |list| list.iter().map(|module| (module.base, module.file.as_ref().map(|file| file.0.clone()))).collect());
    let mut effects = DebugEffects::default();
    if let Some((base, file)) = modules.first().cloned() {
        let (debug_offset, debug_size, entry) = image_header(&mm, base);
        obj::debug_generate(&first, DebugData::CreateProcess { base, start: base.wrapping_add(u64::from(entry)), debug_offset, debug_size, file }, &mut effects);
    }
    for (base, file) in modules.iter().skip(1).cloned() {
        let (debug_offset, debug_size, _) = image_header(&mm, base);
        obj::debug_generate(&first, DebugData::LoadDll { base, debug_offset, debug_size, name: 0, file }, &mut effects);
    }
    for thread in members.iter().skip(1) { obj::debug_generate(thread, DebugData::CreateThread { start: thread.nt_start_address() }, &mut effects); }
    effects.apply();
}

/// `(PointerToSymbolTable, NumberOfSymbols, AddressOfEntryPoint)` of the
/// image mapped at `base`, zero where unreadable. # C: O(1)
fn image_header(mm: &vmm::AddressSpace, base: u64) -> (u32, u32, u32) {
    let word = |at: u64| { let mut bytes = [0u8; 4]; (crate::nt_process_memory::read_remote(mm, at, &mut bytes) == 4).then(|| u32::from_le_bytes(bytes)) };
    let Some(nt) = word(base + 0x3c).map(|offset| base + u64::from(offset)) else { return (0, 0, 0); };
    (word(nt + 12).unwrap_or(0), word(nt + 16).unwrap_or(0), word(nt + 40).unwrap_or(0))
}

/// Report a state change of `task`'s process, if debugged. # C: O(1)
pub(crate) fn report(task: &Arc<Task>, data: DebugData) {
    if obj::debug_object(&task.thread_group).is_none() { return; }
    let mut effects = DebugEffects::default();
    obj::debug_generate(task, data, &mut effects);
    effects.apply();
}

/// Report an image view mapped at `base` from `file`. # C: O(1)
pub(crate) fn image_mapped(task: &Arc<Task>, mm: &vmm::AddressSpace, base: u64, file: Option<vfs::FileRef>) {
    if obj::debug_object(&task.thread_group).is_none() { return; }
    let (debug_offset, debug_size, _) = image_header(mm, base);
    // The image's name is published through the thread's arbitrary user pointer.
    let name = task.nt_teb().checked_add(5 * 8).unwrap_or(0);
    report(task, DebugData::LoadDll { base, debug_offset, debug_size, name, file });
}

/// Whether `task`'s process is being debugged. # C: O(1)
#[cfg(target_arch = "x86_64")]
pub(crate) fn is_debugged(task: &Arc<Task>) -> bool { obj::debug_object(&task.thread_group).is_some() }

/// Report a first- or second-chance exception and wait until a debugger
/// continues it; the continuation status, or `None` when not debugged.
/// # C: O(1) plus the wait; # Sleeps: yes
#[cfg(target_arch = "x86_64")]
pub(crate) fn exception(task: &Arc<Task>, record: &[u8], first: bool) -> Option<u32> {
    if obj::debug_object(&task.thread_group).is_none() { return None; }
    let word = |at: usize| u32::from_le_bytes(record[at..at + 4].try_into().unwrap_or([0; 4]));
    let quad = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().unwrap_or([0; 8]));
    let count = (word(24) as usize).min(record::MAX_PARAMETERS);
    let params = (0..count).map(|index| quad(32 + 8 * index)).collect();
    let data = DebugData::Exception { first, code: word(0), flags: word(4), record: quad(8), address: quad(16), params };
    let mut effects = DebugEffects::default();
    let event = obj::debug_generate(task, data, &mut effects)?;
    effects.apply();
    // SAFETY: process context of the thread's own exception delivery; the
    // predicate reads the state the continuation publishes before waking.
    let _ = unsafe { sched::live::wait_event_killable(event.waiters(), || event.continued().is_some()) };
    event.continued()
}

/// Handles for `taken` in the debugger's `table`; zero where one cannot be
/// made, as the reference answers. # C: O(1)
fn change(table: &NtHandleTable, taken: &obj::DebugTaken) -> Change {
    let sender = taken.event.sender();
    let thread = || table.insert(obj::thread_object(sender), crate::nt_access::THREAD_ALL_ACCESS).map_or(0, |handle| handle.raw());
    let file = |file: &Option<vfs::FileRef>| file.as_ref().and_then(|file| table.insert(table.new_file(file.clone()), crate::nt_access::FILE_GENERIC_READ)).map_or(0, |handle| handle.raw());
    match taken.event.data() {
        DebugData::CreateThread { start } => Change::CreateThread { thread: thread(), start: *start },
        DebugData::CreateProcess { base, start, debug_offset, debug_size, file: image } => {
            let process = sender.thread_group.leader_task().and_then(|leader| table.insert(obj::process_object(&leader), crate::nt_access::PROCESS_ALL_ACCESS)).map_or(0, |handle| handle.raw());
            Change::CreateProcess { process, thread: thread(), file: file(image), base: *base, debug_offset: *debug_offset, debug_size: *debug_size, start: *start }
        }
        DebugData::ExitThread { code } | DebugData::ExitProcess { code } => Change::Exit { code: *code },
        DebugData::Exception { first, code, flags, record, address, params } =>
            Change::Exception { first: *first, code: *code, flags: *flags, record: *record, address: *address, params: params.clone() },
        DebugData::LoadDll { base, debug_offset, debug_size, name, file: image } =>
            Change::LoadDll { file: file(image), base: *base, debug_offset: *debug_offset, debug_size: *debug_size, name: *name },
        DebugData::UnloadDll { base } => Change::UnloadDll { base: *base },
    }
}

/// `NtWaitForDebugEvent`: take an event; with none, wait once on the
/// object (alertable and timed as asked) and try again, then time out.
fn wait(cur: &Task, debug: u64, alertable: u64, timeout: u64, out: u64) -> u64 {
    let mut waited = false;
    loop {
        let object = match debug_handle(cur, debug, DEBUG_READ_EVENT) { Ok(object) => object, Err(status) => return status };
        let mut effects = DebugEffects::default();
        let result = object.wait(&mut effects);
        effects.signal();
        if let obj::DebugWait::Event(taken) = result {
            let state = taken.event.data().state();
            let bytes = record::state_change(state, taken.pid, taken.tid, &change(cur.thread_group.nt_handles(), &taken));
            return if uaccess::copy_to_user(out, &bytes).is_ok() { STATUS_SUCCESS } else { STATUS_ACCESS_VIOLATION };
        }
        if waited { return STATUS_TIMEOUT; }
        waited = true;
        let status = crate::nt_dispatch::dispatch(NtCall { service: NtService::WaitForSingleObject,
            args: syscall::SyscallArgs { a0: debug, a1: alertable & 0xff, a2: timeout, a3: 0, a4: 0, a5: 0 } });
        if status != STATUS_WAIT_0 { return status; }
    }
}

/// `NtDebugContinue`: the status is checked before the handle; the process
/// and thread the client id names must be the event's.
fn continue_event(cur: &Task, debug: u64, client: u64, status: u32) -> u64 {
    if !matches!(status, obj::DBG_EXCEPTION_HANDLED | obj::DBG_CONTINUE | obj::DBG_REPLY_LATER | obj::DBG_EXCEPTION_NOT_HANDLED) { return STATUS_INVALID_PARAMETER; }
    let object = match debug_handle(cur, debug, DEBUG_READ_EVENT) { Ok(object) => object, Err(status) => return status };
    let (Ok(pid), Ok(tid)) = (uaccess::get_user_u64(client), uaccess::get_user_u64(client + 8)) else { return STATUS_ACCESS_VIOLATION; };
    let (Some(process), Some(thread)) = (sched::registry::lookup_client_id(pid as u32), sched::registry::lookup_client_id(tid as u32)) else { return STATUS_ACCESS_DENIED; };
    let mut effects = DebugEffects::default();
    let result = object.continue_event(&process.thread_group, &thread, status, &mut effects);
    effects.apply();
    match result { Ok(()) => STATUS_SUCCESS, Err(obj::DebugError::InvalidParameter) => STATUS_INVALID_PARAMETER, Err(_) => STATUS_ACCESS_DENIED }
}

/// `NtSetInformationDebugObject`: the kill-on-close flag only.
fn set_information(cur: &Task, debug: u64, class: u32, info: u64, length: u32, ret_len: u64) -> u64 {
    let flags = if class == record::KILL_ON_EXIT_CLASS && length == 4 {
        match uaccess::get_user_u32(info) { Ok(flags) => flags, Err(_) => return STATUS_ACCESS_VIOLATION }
    } else { 0 };
    let flags = match record::set_information(class, length, flags, obj::DEBUG_KILL_ON_CLOSE) {
        Ok(flags) => flags,
        Err((status, report)) => { if report && ret_len != 0 { let _ = uaccess::put_user_u32(ret_len, 4); } return status; }
    };
    let object = match debug_handle(cur, debug, DEBUG_SET_INFORMATION) { Ok(object) => object, Err(status) => return status };
    object.set_flags(flags);
    if ret_len != 0 { let _ = uaccess::put_user_u32(ret_len, 0); }
    STATUS_SUCCESS
}
