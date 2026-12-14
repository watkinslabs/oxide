//! x86-64 native process creation: validate the user ABI, prepare a PE image,
//! then publish one fully initialized task and its process/thread objects.
//! Children: policy validates creation flags; identity publishes canonical executable metadata;
//! handles plans the child's inherited and duplicated handles; startup copies the creator's
//! STARTUPINFO fields and strings. The build itself is
//! `nt_process_build`'s.
#![cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use syscall::nt::NtCall;

mod policy;
pub(crate) mod identity;
use crate::nt_process_create_attrs as attrs;
mod desktop;
pub(crate) mod handles;
mod startup;
pub(crate) mod desktop_launch;

const SUCCESS: u64 = 0;
/// `DEBUG_PROCESS_ASSIGN`.
const DEBUG_PROCESS_ASSIGN: u32 = 0x0002;
const INVALID_PARAMETER: u64 = 0xc000_000d;
const NO_MEMORY: u64 = 0xc000_0017;
const ACCESS_DENIED: u64 = 0xc000_0022;
const INVALID_HANDLE: u64 = 0xc000_0008;
const CREATE_SUSPENDED: u32 = 1;
const PS_CREATE_SUCCESS: u64 = 6;
const PARAM_CURRENT_DIRECTORY_OFF: u64 = 0x38;
const PARAM_CURRENT_DIRECTORY_HANDLE_OFF: u64 = 0x48;
const PARAM_COMMAND_LINE_OFF: u64 = 0x70;
const PARAM_ENVIRONMENT_OFF: u64 = 0x80;

/// Select the child's station/desktop from the parent and install it.
/// The parent's own handles are admitted through its table so the child can
/// never receive rights the parent did not hold.
pub(crate) fn inherit_desktop_membership(parent: &sched::Task, child: &sched::Task)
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
    let Ok(c) = syscall::nt::decode_user_process(call, stack) else { return refused(b"decode"); };
    let Some(cur) = sched::live::current() else { return refused(b"no-current"); };
    if !cur.is_nt_personality()
        || !policy::valid_process_create_flags(c.process_flags as u32)
        || c.thread_flags & !CREATE_SUSPENDED != 0
        || !crate::nt_process_handles::valid_object_attributes(c.process_attributes)
        || !crate::nt_process_handles::valid_object_attributes(c.thread_attributes) {
        return refused(b"flags");
    }
    // PS_CREATE_INFO.Size is not read: both user-mode creation paths leave
    // it uninitialized, and the record is only written below.
    let Some(records) = attribute_records(c.attribute_list) else { return refused(b"attribute-list"); };
    let attrs = match attrs::admit(&records, policy::inherits_process_handles(c.process_flags as u32)) {
        Ok(attrs) => attrs, Err(status) => return status,
    };
    // The parent attribute names the process the child is created under:
    // its handles, job chain, desktop and token, and the parent id the child
    // reports. Without it the creator is the parent.
    let parent = match attrs.parent {
        Some(raw) => match crate::nt_job::resolve(cur.thread_group.nt_handles(), raw, sched::nt_object::NtObjectType::Process,
            crate::nt_access::PROCESS_CREATE_PROCESS).and_then(|object| object.task().ok_or(INVALID_HANDLE)) {
            Ok(task) => Some(task), Err(status) => return status,
        },
        None => None,
    };
    let parent_task: &sched::Task = parent.as_deref().unwrap_or(cur);
    // Job admission precedes any image work: a refused breakaway and a job
    // list naming a handle without the assignment right fail the creation.
    let breakaway = policy::requests_breakaway(c.process_flags as u32);
    if breakaway && !sched::nt_object::breakaway_admitted(&parent_task.thread_group) { return ACCESS_DENIED; }
    let jobs = match attrs.job_list {
        Some(list) => match crate::nt_job::creation_jobs(cur.thread_group.nt_handles(), list.value,
            crate::nt_job_abi::job_list_count(list.size)) { Ok(jobs) => jobs, Err(status) => return status },
        None => Vec::new(),
    };
    // An explicit token must allow query and primary assignment; the child
    // runs a primary copy of it, or of its creator's process token.
    let token = match attrs.token {
        Some(raw) => match crate::nt_token::token_handle(cur, raw, crate::nt_access::TOKEN_QUERY | crate::nt_access::TOKEN_ASSIGN_PRIMARY) {
            Ok((token, _)) => token, Err(status) => return status,
        },
        None => sched::nt_object::process_token(parent_task),
    };
    // Descriptors the process and thread attributes name are stored on the
    // new objects: the process's defaulted from the creator's token, the
    // thread's from the new process's.
    let descriptor = |attributes: Option<syscall::UserPtr<u8>>| crate::nt_named_object::read_attributes(attributes.map_or(0, |ptr| ptr.as_u64()))
        .and_then(crate::nt_named_object::creation_descriptor);
    let process_sd = match descriptor(c.process_attributes) { Ok(sd) => sd, Err(status) => return status };
    let thread_sd = match descriptor(c.thread_attributes) { Ok(sd) => sd, Err(status) => return status };
    // An explicit debug object must allow process assignment.
    let debug = match attrs.debug {
        Some(raw) => match crate::nt_job::resolve(cur.thread_group.nt_handles(), raw, sched::nt_object::NtObjectType::DebugObject, DEBUG_PROCESS_ASSIGN)
            .and_then(|object| object.debug().ok_or(INVALID_HANDLE)) { Ok(debug) => Some(debug), Err(status) => return status },
        None => None,
    };
    let Some((image, image_path)) = image_paths(attrs.image_name) else { return refused(b"image-name"); };
    let (command, environment, current_directory, current_directory_handle, console_handle, standard_handles) =
        match process_parameters(c.process_parameters) { Ok(fields) => fields, Err(stage) => return refused(stage) };
    let Some(startup) = startup::read(c.process_parameters.as_u64()) else { return refused(b"startup"); };
    let list = match attrs.handle_list { Some(record) => match handles::read_list(record) { Ok(list) => Some(list), Err(status) => return status }, None => None };
    let handles = handles::plan(parent_task.thread_group.nt_handles(), policy::inherits_process_handles(c.process_flags as u32),
        list, console_handle, standard_handles);
    let image_key_missing = debug.is_none() && crate::nt_registry::load_order::image_key_missing(&image_path);
    let request = crate::nt_process_build::child::OwnedRequest { parent: parent.clone(), image, image_path, command, environment, current_directory,
        current_directory_handle, image_key_missing, handles, startup: Some(startup), token };
    let (child, continuation) = match crate::nt_process_build::child::build_child(cur, alloc::boxed::Box::new(request)) { Ok(built) => built, Err(status) => return status };
    if let Some(sd) = process_sd.as_ref() {
        child.thread_group.nt_security.store(sd, crate::nt_named_create::ALL_PARTS, Some(&sched::nt_object::process_token(cur).subject()));
    }
    if let Some(sd) = thread_sd.as_ref() {
        child.nt_security.store(sd, crate::nt_named_create::ALL_PARTS, Some(&sched::nt_object::process_token(&child).subject()));
    }
    let table = cur.thread_group.nt_handles();
    // The returned handles record mapped rights (MAXIMUM_ALLOWED is every
    // right) and the inheritance their object attributes ask for.
    let process = table.insert(sched::nt_object::process_object(&child),
        crate::nt_access::handle_access(&crate::nt_access::PROCESS, c.process_access) | crate::nt_access::SYNCHRONIZE);
    let Some(process) = process else { return NO_MEMORY; };
    let thread = table.insert(sched::nt_object::thread_object(&child),
        crate::nt_access::handle_access(&crate::nt_access::THREAD, c.thread_access) | crate::nt_access::SYNCHRONIZE);
    let Some(thread) = thread else { let _ = table.close(process); return NO_MEMORY; };
    let _ = table.set_flags(process, crate::nt_named_create::handle_flags(crate::nt_process_handles::attribute_word(c.process_attributes)));
    let _ = table.set_flags(thread, crate::nt_named_create::handle_flags(crate::nt_process_handles::attribute_word(c.thread_attributes)));
    if uaccess::put_user_u64(c.process_handle.as_u64(), u64::from(process.raw())).is_err()
        || uaccess::put_user_u64(c.thread_handle.as_u64(), u64::from(thread.raw())).is_err() {
        let _ = table.close(thread); let _ = table.close(process); return refused(b"handle-output");
    }
    // PS_CREATE_INFO.SuccessState is the canonical handoff from the kernel
    // process transaction to Wine's RtlCreateUserProcess caller. Keep every
    // field inside the caller-declared 88-byte x64 record initialized; a
    // state-only write leaves stale parameter pointers visible on reuse.
    if !write_create_success(c.create_info.as_u64(), &continuation.prepared().process.environment) {
        let _ = table.close(thread); let _ = table.close(process); return refused(b"create-info");
    }
    if !write_output_attributes(&child, &attrs) {
        let _ = table.close(thread);
        let _ = table.close(process);
        return refused(b"output-attributes");
    }
    // The child joins its creator's job chain and the listed jobs last, so no
    // later failure can leave an unstarted process counted in a job.
    if let Err(error) = sched::nt_object::place_new_process(&parent_task.thread_group, &child.thread_group,
        sched::nt_cid::process_id(&child.thread_group), breakaway, &jobs) {
        let _ = table.close(thread);
        let _ = table.close(process);
        return crate::nt_job_abi::job_error_status(error);
    }
    // The child is debugged by the explicit object (its children too unless
    // refused), else by its creator's when the creator debugs its children.
    sched::nt_object::debug_place_new_process(&child.thread_group, &parent_task.thread_group, debug, policy::refuses_debug_inherit(c.process_flags as u32));
    let _ = continuation.take();
    sched::live::publish_new_task(&child);
    // A debugged child says so and reports its startup state, suspended
    // until the debugger continues each report.
    if sched::nt_object::debug_object(&child.thread_group).is_some() {
        crate::nt_debug_object::set_being_debugged(&child.thread_group, true);
        crate::nt_debug_object::startup_events(&child.thread_group);
    }
    if policy::initial_thread_suspended(c.process_flags as u32, c.thread_flags as u32) { let _ = child.nt_suspend(); }
    // The child's native side starts it even when suspended: a suspension
    // holds it at its start entry, the context its startup record. The
    // creation completes there, as the reference's waits for the child's
    // process initialisation.
    sched::live::wake_new_task(&child);
    // SAFETY: process context of this service, no lock held.
    let _ = unsafe { child.nt_native_thread.wait_started() };
    SUCCESS
}

/// Name the step that refused a creation with `STATUS_INVALID_PARAMETER`:
/// the status line names only the service, and eight steps answer alike.
/// # C: O(1)
pub(crate) fn refused(stage: &'static [u8]) -> u64 {
    klog::write_raw(b"[WINDOWS-PE-CREATE-REFUSED] stage=");
    klog::write_raw(stage);
    klog::write_raw(b"\n");
    INVALID_PARAMETER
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
/// A refusal names the field that could not be read.
fn process_parameters(params: syscall::UserPtr<u8>) -> Result<(String, Vec<String>, String, u64, u64, [u64; 3]), &'static [u8]> {
    let command = unicode_field(params.as_u64(), PARAM_COMMAND_LINE_OFF).ok_or(b"command-line".as_slice())?;
    let environment = read_u64(params.as_u64() + PARAM_ENVIRONMENT_OFF).and_then(read_environment).ok_or(b"environment".as_slice())?;
    let current_directory = unicode_field(params.as_u64(), PARAM_CURRENT_DIRECTORY_OFF).ok_or(b"current-directory".as_slice())?;
    let words = || -> Option<(u64, u64, [u64; 3])> {
        Some((read_u64(params.as_u64() + PARAM_CURRENT_DIRECTORY_HANDLE_OFF)?, read_u64(params.as_u64() + 0x10)?,
            [read_u64(params.as_u64() + 0x20)?, read_u64(params.as_u64() + 0x28)?, read_u64(params.as_u64() + 0x30)?]))
    };
    let (current_directory_handle, console_handle, standard_handles) = words().ok_or(b"handles".as_slice())?;
    Ok((command, environment, current_directory, current_directory_handle,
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

fn read_environment(pointer: u64) -> Option<Vec<String>> {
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
fn write_output_attributes(child: &sched::Task, attrs: &attrs::CreateAttributes) -> bool {
    let put = |record: attrs::PsAttribute, bytes: &[u8]| -> bool {
        let n = attrs::output_bytes(record.size, bytes.len() as u64);
        uaccess::copy_to_user(record.value, &bytes[..n as usize]).is_ok()
            && (record.return_length == 0 || uaccess::put_user_u64(record.return_length, n).is_ok())
    };
    if let Some(record) = attrs.client_id {
        let mut id = [0u8; attrs::CLIENT_ID_BYTES as usize];
        id[..8].copy_from_slice(&u64::from(sched::nt_cid::process_id(&child.thread_group)).to_le_bytes());
        id[8..].copy_from_slice(&u64::from(sched::nt_cid::thread_id(child)).to_le_bytes());
        if !put(record, &id) { return false; }
    }
    if let Some(record) = attrs.image_info {
        let Ok(info) = crate::nt_info::image_information(child) else { return false; };
        if !put(record, &info) { return false; }
    }
    true
}
