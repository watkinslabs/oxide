//! Native NT job services: create/open, assignment, termination, membership
//! test and the information classes. Thin shim over the scheduler's job
//! forest (`sched::nt_object::job`); every decision is in `nt_job_abi`.

#![cfg(target_os = "oxide-kernel")]

use alloc::{sync::Arc, vec::Vec};
use syscall::nt::{NtCall, NtService};
use sched::nt_object::{NtHandle, NtHandleTable, NtJob, NtObject, NtObjectType};
use crate::nt_access::{JOB, JOB_OBJECT_ASSIGN_PROCESS, JOB_OBJECT_QUERY, JOB_OBJECT_SET_ATTRIBUTES,
    JOB_OBJECT_TERMINATE, IO_COMPLETION_MODIFY_STATE};
use crate::nt_job_abi::*;
use crate::nt_named_create::{admit_attributes, named_create, names_object, Attributes, OBJ_PERMANENT,
    STATUS_OBJECT_NAME_INVALID};

const CURRENT_PROCESS: u64 = u64::MAX;
const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_SET_QUOTA: u32 = 0x0100;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;

/// Route every job service to its owner here. # C: O(1) plus the service
pub fn dispatch(call: NtCall) -> Option<u64> {
    let service = call.service;
    if !matches!(service, NtService::CreateJobObject | NtService::OpenJobObject | NtService::AssignProcessToJobObject
        | NtService::TerminateJobObject | NtService::NtIsProcessInJob | NtService::SetInformationJobObject
        | NtService::QueryInformationJobObject) { return None; }
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let a = call.args;
    Some(match service {
        NtService::CreateJobObject => create(&cur, a.a0, crate::nt_obj_sig::ulong(a.a1), a.a2, false),
        NtService::OpenJobObject => create(&cur, a.a0, crate::nt_obj_sig::ulong(a.a1), a.a2, true),
        NtService::AssignProcessToJobObject => assign(&cur, a.a0, a.a1),
        NtService::TerminateJobObject => terminate(&cur, a.a0, crate::nt_obj_sig::ulong(a.a1)),
        NtService::NtIsProcessInJob => in_job(&cur, a.a0, a.a1),
        NtService::SetInformationJobObject => set_information(&cur, a.a1, a.a2, a.a3, a.a0),
        _ => query_information(&cur, a.a0, a.a1, a.a2, a.a3, a.a4),
    })
}

/// Resolve `raw` to an object of `kind` holding `access`. # C: O(1)
pub(crate) fn resolve(table: &NtHandleTable, raw: u64, kind: NtObjectType, access: u32) -> Result<Arc<NtObject>, u64> {
    if raw > u32::MAX as u64 { return Err(STATUS_INVALID_HANDLE); }
    let handle = NtHandle::from_raw(raw as u32);
    let object = table.get(handle, 0);
    let kind_ok = object.as_ref().is_some_and(|object| object.kind() == kind);
    handle_status(object.is_some(), kind_ok, table.get(handle, access).is_some())?;
    object.ok_or(STATUS_INVALID_HANDLE)
}

/// Resolve a job handle with `access`. # C: O(1)
pub(crate) fn resolve_job(table: &NtHandleTable, raw: u64, access: u32) -> Result<Arc<NtJob>, u64> {
    resolve(table, raw, NtObjectType::Job, access)?.job().ok_or(STATUS_INVALID_HANDLE)
}

fn resolve_process(cur: &sched::Task, raw: u64, access: u32) -> Result<Arc<sched::Task>, u64> {
    if raw == CURRENT_PROCESS { return sched::registry::lookup(cur.tid).ok_or(STATUS_INVALID_HANDLE); }
    resolve(cur.thread_group.nt_handles(), raw, NtObjectType::Process, access)?.task().ok_or(STATUS_INVALID_HANDLE)
}

fn read_attributes(pointer: u64) -> Result<Option<Attributes>, u64> {
    if pointer == 0 { return Ok(None); }
    let fault = |_| STATUS_INVALID_PARAMETER;
    let length = uaccess::get_user_u32(pointer).map_err(fault)?;
    let root = uaccess::get_user_u64(pointer + 8).map_err(fault)?;
    let name = uaccess::get_user_u64(pointer + 16).map_err(fault)?;
    let attributes = uaccess::get_user_u32(pointer + 24).map_err(fault)?;
    let name = if name == 0 { None } else {
        let length = uaccess::get_user_u32(name).map_err(fault)? as u16;
        Some((uaccess::get_user_u64(name + 8).map_err(fault)?, length))
    };
    Ok(Some(Attributes { length, root, attributes, name }))
}

/// `NtCreateJobObject` / `NtOpenJobObject`: the output handle is zeroed
/// first, then attributes are admitted, then the name decides. # C: O(N_namespace)
fn create(cur: &sched::Task, out: u64, access: u32, attr: u64, open: bool) -> u64 {
    if uaccess::put_user_u64(out, 0).is_err() { return STATUS_INVALID_PARAMETER; }
    let attrs = match read_attributes(attr) { Ok(attrs) => attrs, Err(status) => return status };
    if let Err(status) = admit_attributes(attrs, open) { return status; }
    let table = cur.thread_group.nt_handles();
    let granted = JOB.map(access);
    let flags = attrs.map_or(0, |a| a.attributes);
    let (object, status) = if open {
        if !names_object(attrs) { return STATUS_OBJECT_TYPE_MISMATCH; }
        let Some(path) = crate::nt_directory::resolve_object_path(attr, table) else { return STATUS_OBJECT_NAME_INVALID; };
        let Some(object) = sched::nt_object::lookup_object(&path, NtObjectType::Job) else { return STATUS_OBJECT_NAME_NOT_FOUND; };
        if granted == 0 { return STATUS_ACCESS_DENIED; }
        (object, STATUS_SUCCESS)
    } else if names_object(attrs) {
        let Some(path) = crate::nt_directory::resolve_object_path(attr, table) else { return STATUS_OBJECT_NAME_INVALID; };
        let (object, state) = sched::nt_object::publish(&path, table.new_job());
        let (status, handle) = named_create(state, flags);
        if !handle { return status; }
        if state == sched::nt_object::NamedObjectState::Created && flags & OBJ_PERMANENT != 0 {
            sched::nt_object::make_permanent(&object);
        }
        (object, status)
    } else { (table.new_job(), STATUS_SUCCESS) };
    let Some(native) = table.insert(object, granted) else { return STATUS_NO_MEMORY; };
    if uaccess::put_user_u64(out, u64::from(native.raw())).is_err() {
        let _ = table.close(native);
        return STATUS_INVALID_PARAMETER;
    }
    status
}

/// Whether the process has begun its exit and can join no job. # C: O(1)
fn terminating(task: &sched::Task) -> bool {
    task.thread_group.group_exit_status().is_some() || task.thread_group.live_count() == 0
}

/// `NtAssignProcessToJobObject`: the job is resolved before the process. # C: O(depth)
fn assign(cur: &sched::Task, job: u64, process: u64) -> u64 {
    let job = match resolve_job(cur.thread_group.nt_handles(), job, JOB_OBJECT_ASSIGN_PROCESS) { Ok(job) => job, Err(status) => return status };
    let task = match resolve_process(cur, process, PROCESS_SET_QUOTA | PROCESS_TERMINATE) { Ok(task) => task, Err(status) => return status };
    if terminating(task.as_ref()) { return STATUS_PROCESS_IS_TERMINATING; }
    let pid = task.tgid.load(core::sync::atomic::Ordering::Acquire);
    match sched::nt_object::assign_job(&job, &task.thread_group, pid) { Ok(()) => STATUS_SUCCESS, Err(error) => job_error_status(error) }
}

/// `NtTerminateJobObject`: every member, nested jobs included, ends with
/// `status`; a caller inside the job ends with it too. # C: O(N_members)
fn terminate(cur: &sched::Task, job: u64, status: u32) -> u64 {
    let job = match resolve_job(cur.thread_group.nt_handles(), job, JOB_OBJECT_TERMINATE) { Ok(job) => job, Err(status) => return status };
    job.terminate(crate::nt_process_policy::termination_exit_status(status));
    STATUS_SUCCESS
}

/// `NtIsProcessInJob`: a zero job asks whether the process is in any job. # C: O(depth)
fn in_job(cur: &sched::Task, process: u64, job: u64) -> u64 {
    let task = match resolve_process(cur, process, PROCESS_QUERY_INFORMATION) { Ok(task) => task, Err(status) => return status };
    let member = if job == 0 { sched::nt_object::process_job(&task.thread_group).is_some() } else {
        match resolve_job(cur.thread_group.nt_handles(), job, JOB_OBJECT_QUERY) {
            Ok(job) => job.contains(&task.thread_group), Err(status) => return status,
        }
    };
    if member { STATUS_PROCESS_IN_JOB } else { STATUS_PROCESS_NOT_IN_JOB }
}

fn copy_record(pointer: u64, length: usize) -> Result<Vec<u8>, u64> {
    let mut bytes = alloc::vec![0u8; length];
    if pointer == 0 || uaccess::copy_from_user(&mut bytes, pointer).is_err() { return Err(STATUS_INVALID_PARAMETER); }
    Ok(bytes)
}

/// `NtSetInformationJobObject(handle, class, info, length)`. # C: O(N_members)
fn set_information(cur: &sched::Task, class: u64, info: u64, length: u64, handle: u64) -> u64 {
    let length = crate::nt_ulong::ulong(length);
    let request = match set_request(crate::nt_token_args::ulong(class), length) { Ok(request) => request, Err(status) => return status };
    let table = cur.thread_group.nt_handles();
    match request {
        SetRequest::UiRestrictions => STATUS_SUCCESS,
        SetRequest::Limits { extended } => {
            let limits = match copy_record(info, length).and_then(|bytes| limits_from(&bytes, extended)) { Ok(limits) => limits, Err(status) => return status };
            match resolve_job(table, handle, JOB_OBJECT_SET_ATTRIBUTES) { Ok(job) => { job.set_limits(limits); STATUS_SUCCESS } Err(status) => status }
        }
        SetRequest::CompletionPort => {
            let (key, port) = match copy_record(info, length) { Ok(bytes) => completion_port_from(&bytes), Err(status) => return status };
            let job = match resolve_job(table, handle, JOB_OBJECT_SET_ATTRIBUTES) { Ok(job) => job, Err(status) => return status };
            if port == 0 { let _ = job.set_completion_port(None); return STATUS_SUCCESS; }
            if job.has_completion_port() { return STATUS_INVALID_PARAMETER; }
            let port = match resolve(table, port, NtObjectType::CompletionPort, IO_COMPLETION_MODIFY_STATE).map(|object| object.completion()) {
                Ok(Some(port)) => port, Ok(None) => return STATUS_OBJECT_TYPE_MISMATCH, Err(status) => return status,
            };
            match job.set_completion_port(Some((port, key))) { Ok(()) => STATUS_SUCCESS, Err(error) => job_error_status(error) }
        }
    }
}

/// `NtQueryInformationJobObject(handle, class, info, length, return_length)`.
/// A zero handle names the caller's own job. # C: O(N_members)
fn query_information(cur: &sched::Task, handle: u64, class: u64, info: u64, length: u64, ret_len: u64) -> u64 {
    let length = crate::nt_ulong::ulong(length);
    let request = match query_request(crate::nt_token_args::ulong(class), length) { Ok(request) => request, Err(status) => return status };
    let job = match sched::nt_object::process_job(&cur.thread_group) {
        Some(job) if handle == 0 => Ok(job),
        _ => resolve_job(cur.thread_group.nt_handles(), handle, JOB_OBJECT_QUERY),
    };
    let put_len = |bytes: usize| ret_len == 0 || uaccess::put_user_u32(ret_len, bytes as u32).is_ok();
    let (record, status) = match (request, job) {
        (QueryRequest::Accounting, job) => {
            let (record, status) = match job {
                Ok(job) => { let (total, active) = job.accounting(); (Some(accounting_record(total, active).to_vec()), STATUS_SUCCESS) }
                Err(status) => (None, status),
            };
            if let Some(record) = record.as_ref() { if uaccess::copy_to_user(info, record).is_err() { return STATUS_INVALID_PARAMETER; } }
            if !put_len(BASIC_ACCOUNTING_BYTES) { return STATUS_INVALID_PARAMETER; }
            return status;
        }
        (_, Err(status)) => return status,
        (QueryRequest::ProcessIds { capacity }, Ok(job)) => {
            let ids = job.process_ids(capacity);
            process_id_list(&ids, job.accounting().1, capacity)
        }
        (QueryRequest::Limits { extended }, Ok(job)) => (limits_record(job.limits(), extended), STATUS_SUCCESS),
    };
    if uaccess::copy_to_user(info, &record).is_err() || !put_len(record.len()) { return STATUS_INVALID_PARAMETER; }
    status
}

/// Resolve a creation job list: `count` handles at `pointer`, each needing
/// the assignment right. # C: O(count)
// Consumed by native process creation, which exists on x86-64 only.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn creation_jobs(table: &NtHandleTable, pointer: u64, count: u64) -> Result<Vec<Arc<NtJob>>, u64> {
    let mut jobs = Vec::new();
    for index in 0..count {
        let address = index.checked_mul(8).and_then(|offset| pointer.checked_add(offset)).ok_or(STATUS_INVALID_PARAMETER)?;
        let raw = uaccess::get_user_u64(address).map_err(|_| STATUS_INVALID_PARAMETER)?;
        jobs.push(resolve_job(table, raw, JOB_OBJECT_ASSIGN_PROCESS)?);
    }
    Ok(jobs)
}
