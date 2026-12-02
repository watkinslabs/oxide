//! x86-64 native process creation: validate the user ABI, prepare a PE image,
//! then publish one fully initialized task and its process/thread objects.
//! Children: policy validates creation flags; identity publishes canonical executable metadata.
#![cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use core::sync::atomic::Ordering;
use syscall::nt::NtCall;

mod policy;
mod identity;
use crate::nt_process_create_attrs as attrs;
mod desktop;

const SUCCESS: u64 = 0;
const INVALID_PARAMETER: u64 = 0xc000_000d;
const NO_MEMORY: u64 = 0xc000_0017;
const ACCESS_DENIED: u64 = 0xc000_0022;
const CREATE_SUSPENDED: u32 = 1;
const PS_CREATE_SUCCESS: u64 = 6;
const PARAM_CURRENT_DIRECTORY_OFF: u64 = 0x38;
const PARAM_CURRENT_DIRECTORY_HANDLE_OFF: u64 = 0x48;
const PARAM_COMMAND_LINE_OFF: u64 = 0x70;
const PARAM_ENVIRONMENT_OFF: u64 = 0x80;

/// Select the child's station/desktop from the parent and install it.
/// The parent's own handles are admitted through its table so the child can
/// never receive rights the parent did not hold.
fn inherit_desktop_membership(parent: &sched::Task, child: &sched::Task)
    -> Result<(), crate::nt_process_membership::DesktopMembershipError> {
    let table = parent.thread_group.nt_handles();
    // Rights come from the parent's own handle on each object, so a child can
    // never be granted access the parent does not hold. A membership object the
    // parent holds no handle to is not admitted at all.
    let admit = |object: Option<Arc<sched::nt_object::NtObject>>| object.and_then(|object| {
        let access = table.granted_access_for(&object)?;
        Some(crate::nt_process_membership::AdmittedHandle { object, access })
    });
    let station = parent.thread_group.nt_window_station.lock().clone();
    let thread_desktop = parent.nt_desktop.lock().object();
    let default_desktop = parent.thread_group.nt_default_desktop.lock().object();
    let membership = crate::nt_process_membership::select_process_membership(crate::nt_process_membership::ProcessDesktopCandidates {
        inherited_station: None, inherited_desktop: None,
        explicit_station: None, explicit_desktop: None,
        parent_station: admit(station),
        parent_thread_desktop: admit(thread_desktop),
        parent_default_desktop: admit(default_desktop),
    })?;
    desktop::attach_process_membership(child, &membership)
}

/// Dispatch the real child-image transaction.  Only the x86-64 native path
/// is exposed: this kernel deliberately does not promise a 32-bit Windows ABI.
pub fn dispatch(call: NtCall, stack: [u64; 5]) -> u64 {
    let Ok(c) = syscall::nt::decode_user_process(call, stack) else { return INVALID_PARAMETER; };
    let Some(cur) = sched::live::current() else { return INVALID_PARAMETER; };
    if !cur.is_nt_personality()
        || !policy::valid_process_create_flags(c.process_flags as u32)
        || c.thread_flags & !CREATE_SUSPENDED != 0
        || !crate::nt_process_handles::valid_object_attributes(c.process_attributes)
        || !crate::nt_process_handles::valid_object_attributes(c.thread_attributes) {
        return INVALID_PARAMETER;
    }
    // PS_CREATE_INFO.Size is not read: both user-mode creation paths leave
    // it uninitialized, and the record is only written below.
    let Some(records) = attribute_records(c.attribute_list) else { return INVALID_PARAMETER; };
    let attrs = match attrs::admit(&records, policy::inherits_process_handles(c.process_flags as u32)) {
        Ok(attrs) => attrs, Err(status) => return status,
    };
    // Job admission precedes any image work: a refused breakaway and a job
    // list naming a handle without the assignment right fail the creation.
    let breakaway = policy::requests_breakaway(c.process_flags as u32);
    if breakaway && !sched::nt_object::breakaway_admitted(&cur.thread_group) { return ACCESS_DENIED; }
    let jobs = match attrs.job_list {
        Some(list) => match crate::nt_job::creation_jobs(cur.thread_group.nt_handles(), list.value,
            crate::nt_job_abi::job_list_count(list.size)) { Ok(jobs) => jobs, Err(status) => return status },
        None => Vec::new(),
    };
    let Some((image, image_path)) = image_paths(attrs.image_name) else { return INVALID_PARAMETER; };
    let Some((command, environment, current_directory, current_directory_handle, console_handle, standard_handles)) =
        process_parameters(c.process_parameters) else { return INVALID_PARAMETER; };
    let catalog = cur.thread_group.nt_module_catalog();
    let bootstrap = cur.thread_group.nt_bootstrap();
    let unixlib_search = cur.thread_group.nt_unixlib_search();
    let mut child_environment = environment;
    if bootstrap.is_some() && !child_environment.iter().any(|(name, _)| name == "OXIDE_WINE_UNIXLIB_PATH") {
        if let Some(path) = unixlib_search.as_ref().and_then(|search| search.module_path(b"win32u.so")) {
            if let Ok(path) = String::from_utf8(path) {
                child_environment.push(("OXIDE_WINE_UNIXLIB_PATH".into(), path));
            }
        }
    }
    let environment_refs: Vec<(&str, &str)> = child_environment.iter().map(|(name, value)|
        (name.as_str(), value.as_str())).collect();
    let params = elf_load::process_env::NtProcessParameters {
        current_directory: current_directory.as_str(), current_directory_handle,
        console_handle, standard_handles,
    };
    let (blob, vp) = match crate::nt_process_image::open_for_read(&cur, &image) { Ok(v) => v, Err(status) => return status };
    let vp = Some(vp);
    let tid = sched::live::next_tid();
    let Ok(prepared) = crate::pe_exec::prepare_pe_process(&cur, image_path.as_bytes(), &blob,
        Some(command.as_str()), &environment_refs, Some(&params), vp.as_ref(), catalog.as_deref(), tid, tid, false, bootstrap.as_deref()) else { return INVALID_PARAMETER; };
    let Ok(continuation) = crate::pe_exec::PeLaunchContinuation::new(prepared) else { return INVALID_PARAMETER; };
    let prepared = continuation.prepared();
    // Each process owns its registry connection, as each process owns its
    // own server channel: the child gets a new stream to the same service,
    // never its creator's, so no two processes' frames meet on one stream.
    let registry = match cur.thread_group.nt_registry_endpoint() {
        Some(endpoint) => match crate::nt_registry_connect::for_child(&endpoint) { Ok(own) => Some(own), Err(status) => return status },
        None => None,
    };

    // Everything above is private and fallible.  From here the task is built
    // unpublished, so a caller cannot observe an image without its PEB/TEB.
    let child = match unsafe { sched::live::new_user_task_unpublished(tid, 0, 0,
        "nt-process", Arc::clone(&prepared.mm)) } {
        Ok(task) => task,
        Err(_) => return NO_MEMORY,
    };
    if child.alloc_pid_mappings(&[], true).is_err() { return NO_MEMORY; }
    child.parent_tid.store(cur.tid, Ordering::Release);
    child.exit_signal.store(sched::signum::Signum::Sigchld as u8, Ordering::Release);
    child.inherit_fs_context_from(&cur, false);
    child.set_pgrp(cur.pgrp());
    child.set_session(cur.session());
    child.inherit_audit_identity(&cur);
    child.set_nt_personality(true);
    sched::initialize_new_thread(&child);
    child.set_nt_peb(prepared.process.environment.peb.as_u64());
    child.set_nt_teb(prepared.process.environment.teb.as_u64());
    // A resolved VfsPath is the proof that this request's image name is also a
    // real host pathname; without one the bytes came from the rootfs blob and
    // name no file a reader could open.
    let host_path = vp.as_ref().map(|_| image.as_str());
    identity::publish(&child, crate::nt_process_naming::comm_of(&image_path), host_path, command.as_str());
    if let Some(catalog) = catalog { child.thread_group.set_nt_module_catalog(catalog); }
    child.thread_group.set_nt_bootstrap(bootstrap.as_deref());
    child.thread_group.set_nt_unixlib_search(unixlib_search);
    child.thread_group.set_nt_registry_endpoint(registry);
    // The child joins its parent's station and desktop before publication. A
    // child without membership could create no window that resolves against
    // the desktop root, and inheriting the objects rather than their names is
    // what keeps one canonical hierarchy instead of a per-process lookup.
    if let Err(error) = inherit_desktop_membership(&cur, &child) {
        let _ = error;
        return INVALID_PARAMETER;
    }
    // The child owns an independent descriptor snapshot, as after fork and
    // exec; a shared Arc would make parent-side closes visible in the child.
    if let Some(fd) = cur.clone_fd_table() {
        unsafe { child.replace_fd_table(Some(Arc::new(attrs::child_descriptors(&fd)))); }
    }
    let startup = continuation.startup();
    unsafe { sched::live::arm_user_entry_with_argument(&child, prepared.initial_entry, prepared.initial_stack, prepared.initial_argument); }
    // The NT TEB is addressed through GS on x86-64.  `arm_user_entry` builds
    // a generic user context, so the native process transaction must publish
    // the image-specific GS base before the task becomes visible to the
    // scheduler; otherwise the first instruction in ntdll/user32 observes a
    // zero TEB even though the task metadata points at the right one.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ctx = child.arch_ctx_ptr::<hal_x86_64::ContextX86_64>();
        (*ctx).gs_base = startup.gs_base.as_u64();
    }

    let table = cur.thread_group.nt_handles();
    let process = table.insert(table.new_process(Arc::clone(&child)),
        c.process_access | crate::nt_process_handles::SYNCHRONIZE);
    let Some(process) = process else { return NO_MEMORY; };
    let thread = table.insert(table.new_thread(Arc::clone(&child)),
        c.thread_access | crate::nt_process_handles::SYNCHRONIZE);
    let Some(thread) = thread else { let _ = table.close(process); return NO_MEMORY; };
    if uaccess::put_user_u64(c.process_handle.as_u64(), u64::from(process.raw())).is_err()
        || uaccess::put_user_u64(c.thread_handle.as_u64(), u64::from(thread.raw())).is_err() {
        let _ = table.close(thread); let _ = table.close(process); return INVALID_PARAMETER;
    }
    // PS_CREATE_INFO.SuccessState is the canonical handoff from the kernel
    // process transaction to Wine's RtlCreateUserProcess caller. Keep every
    // field inside the caller-declared 88-byte x64 record initialized; a
    // state-only write leaves stale parameter pointers visible on reuse.
    if !write_create_success(c.create_info.as_u64(), &prepared.process.environment) {
        let _ = table.close(thread); let _ = table.close(process); return INVALID_PARAMETER;
    }
    if !write_output_attributes(&cur, &child, &attrs) {
        let _ = table.close(thread);
        let _ = table.close(process);
        return INVALID_PARAMETER;
    }
    // The child joins its creator's job chain and the listed jobs last, so no
    // later failure can leave an unstarted process counted in a job.
    if let Err(error) = sched::nt_object::place_new_process(&cur.thread_group, &child.thread_group,
        child.tgid.load(Ordering::Acquire), breakaway, &jobs) {
        let _ = table.close(thread);
        let _ = table.close(process);
        return crate::nt_job_abi::job_error_status(error);
    }
    let _ = continuation.take();
    sched::live::publish_new_task(&child);
    if policy::initial_thread_suspended(c.process_flags as u32, c.thread_flags as u32) { let _ = child.nt_suspend(); }
    else { sched::live::wake_new_task(&child); }
    SUCCESS
}

fn write_create_success(address: u64, environment: &elf_load::process_env::NtProcessEnvironment) -> bool {
    uaccess::put_user_u64(address + 8, PS_CREATE_SUCCESS).is_ok()
        && uaccess::put_user_u32(address + 16, 0).is_ok()
        && uaccess::put_user_u64(address + 24, 0).is_ok()
        && uaccess::put_user_u64(address + 32, 0).is_ok()
        && uaccess::put_user_u64(address + 40, environment.process_parameters.as_u64()).is_ok()
        && uaccess::put_user_u32(address + 48, 0).is_ok()
        && uaccess::put_user_u32(address + 52, 1).is_ok()
        && uaccess::put_user_u64(address + 56, environment.peb.as_u64()).is_ok()
        && uaccess::put_user_u64(address + 64, 0).is_ok()
        && uaccess::put_user_u32(address + 72, 0).is_ok()
}

fn read_u16(address: u64) -> Option<u16> {
    let mut bytes = [0u8; 2];
    uaccess::copy_from_user(&mut bytes, address).ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u64(address: u64) -> Option<u64> { uaccess::get_user_u64(address).ok() }

/// Copy the normalized RTL process parameters before creating the child.
/// The returned strings own their storage so no parent address-space pointer
/// survives the transaction.
fn process_parameters(params: syscall::UserPtr<u8>) -> Option<(String, Vec<(String, String)>, String, u64, u64, [u64; 3])> {
    let command = unicode_field(params.as_u64(), PARAM_COMMAND_LINE_OFF)?;
    let environment = read_environment(read_u64(params.as_u64() + PARAM_ENVIRONMENT_OFF)?)?;
    let current_directory = unicode_field(params.as_u64(), PARAM_CURRENT_DIRECTORY_OFF)?;
    let current_directory_handle = read_u64(params.as_u64() + PARAM_CURRENT_DIRECTORY_HANDLE_OFF)?;
    let console_handle = read_u64(params.as_u64() + 0x10)?;
    let standard_handles = [read_u64(params.as_u64() + 0x20)?,
        read_u64(params.as_u64() + 0x28)?, read_u64(params.as_u64() + 0x30)?];
    Some((command, environment, current_directory, current_directory_handle,
        console_handle, standard_handles))
}

fn unicode_field(base: u64, offset: u64) -> Option<String> {
    let length = read_u16(base.checked_add(offset)?)? as usize;
    let buffer = read_u64(base.checked_add(offset + 8)?)?;
    if length == 0 || length > 32 * 1024 || length & 1 != 0 || buffer == 0 { return None; }
    let mut bytes = vec![0u8; length];
    uaccess::copy_from_user(&mut bytes, buffer).ok()?;
    let units: Vec<u16> = bytes.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
    crate::nt_process_parameters::decode_utf16(&units)
}

fn read_environment(pointer: u64) -> Option<Vec<(String, String)>> {
    if pointer == 0 { return Some(Vec::new()); }
    const MAX_ENVIRONMENT_BYTES: usize = 1024 * 1024;
    let mut units = Vec::new();
    let mut previous_zero = false;
    for index in 0..(MAX_ENVIRONMENT_BYTES / 2) {
        let address = pointer.checked_add((index * 2) as u64)?;
        let mut bytes = [0u8; 2];
        uaccess::copy_from_user(&mut bytes, address).ok()?;
        let unit = u16::from_le_bytes(bytes);
        units.push(unit);
        if unit == 0 {
            if previous_zero { return crate::nt_process_parameters::parse_environment(&units); }
            previous_zero = true;
        } else { previous_zero = false; }
    }
    None
}

/// Copy every declared `PS_ATTRIBUTE` record before any is interpreted.
fn attribute_records(list: syscall::UserPtr<u8>) -> Option<Vec<attrs::PsAttribute>> {
    let base = list.as_u64();
    let count = attrs::record_count(uaccess::get_user_u64(base).ok()?)?;
    let mut records = Vec::with_capacity(count as usize);
    for i in 0..count {
        let p = base.checked_add(attrs::LIST_HEADER_BYTES + i * attrs::RECORD_BYTES)?;
        records.push(attrs::PsAttribute {
            attribute: uaccess::get_user_u64(p).ok()?, size: uaccess::get_user_u64(p + 8).ok()?,
            value: uaccess::get_user_u64(p + 16).ok()?, return_length: uaccess::get_user_u64(p + 24).ok()?,
        });
    }
    Some(records)
}

/// Copy the image-name payload and translate it to (VFS path, DOS spelling).
fn image_paths(record: Option<attrs::PsAttribute>) -> Option<(String, String)> {
    let record = record?;
    let mut raw = vec![0u8; record.size as usize];
    uaccess::copy_from_user(&mut raw, record.value).ok()?;
    let units: Vec<u16> = raw.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
    attrs::image_paths(&units)
}

/// Fill the caller's output records: each receives at most its slot size and
/// reports the bytes written through its optional return-length pointer.
fn write_output_attributes(cur: &sched::Task, child: &sched::Task, attrs: &attrs::CreateAttributes) -> bool {
    let put = |record: attrs::PsAttribute, bytes: &[u8]| -> bool {
        let n = attrs::output_bytes(record.size, bytes.len() as u64);
        uaccess::copy_to_user(record.value, &bytes[..n as usize]).is_ok()
            && (record.return_length == 0 || uaccess::put_user_u64(record.return_length, n).is_ok())
    };
    if let Some(record) = attrs.client_id {
        let mut id = [0u8; attrs::CLIENT_ID_BYTES as usize];
        id[..8].copy_from_slice(&(child.tgid.load(Ordering::Acquire) as u64).to_le_bytes());
        id[8..].copy_from_slice(&(child.tid as u64).to_le_bytes());
        if !put(record, &id) { return false; }
    }
    if let Some(record) = attrs.image_info {
        let Ok(info) = crate::nt_info::image_information(cur, child) else { return false; };
        if !put(record, &info) { return false; }
    }
    true
}
