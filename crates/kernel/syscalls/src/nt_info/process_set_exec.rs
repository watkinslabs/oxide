//! `NtSetInformationProcess` executor: length, value, handle, then the
//! owning subsystem applies the value.

extern crate alloc;

use core::sync::atomic::Ordering;
use sched::Task;

use super::contract::{decide, Class, Target};
use super::exec_common::{caller, process, read, system_affinity, threads_of};
use super::handle::CURRENT_PROCESS;
use super::process_set::{self as table, Record};
use super::status::{INVALID_PARAMETER, NO_MEMORY, PRIVILEGE_NOT_HELD, SUCCESS};

/// Run one `NtSetInformationProcess` call. # C: O(threads)
pub fn run(handle: u64, class: u32, info: u64, length: u32) -> u64 {
    let cur = match caller() { Ok(cur) => cur, Err(status) => return status };
    let (contract, record) = match table::class(class) {
        None => return table::DEFAULT_STATUS,
        Some(Class::Refused(status) | Class::Unsupported(status)) => return status,
        Some(Class::Decided(contract, record)) => (contract, record),
    };
    let decision = decide(contract, length, info == 0, handle == CURRENT_PROCESS, |_| Ok(()));
    if decision.status != SUCCESS { return decision.status; }
    let bytes = match decision.transfer { Some(bytes) => match read(info, bytes as usize) { Ok(bytes) => bytes, Err(status) => return status }, None => alloc::vec::Vec::new() };
    let word = |at: usize| bytes.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let quad = |at: usize| bytes.get(at..at + 8).map_or(0, |b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]));
    // Values the caller's side refuses before naming the process.
    if record == Record::AffinityMask {
        if let Err(status) = table::affinity(quad(0), system_affinity()) { return status; }
    }
    if record == Record::StackAllocation { return stack_allocation(info, length); }
    let target = match contract.target {
        Target::Handle(access) => match process(cur, handle, access) { Ok(target) => target, Err(status) => return status },
        _ => match cur.thread_group.leader_task().or_else(|| sched::registry::lookup(cur.tid)) { Some(task) => task, None => return INVALID_PARAMETER },
    };
    let permit = cur.has_cap(sched::cap::SYS_NICE);
    let request = match record {
        Record::HardErrorMode => { cur.thread_group.nt_hard_error_mode.store(word(0), Ordering::Release); return SUCCESS; }
        Record::PowerThrottling => return SUCCESS,
        Record::AffinityMask => return set_affinity(&target, quad(0)),
        Record::PriorityClass => {
            let Some(class) = table::priority_class(bytes[1]) else { return INVALID_PARAMETER; };
            sched::NtProcessSchedRequest::PriorityClass { class: sched_class(class), foreground: Some(bytes[0] != 0), may_increase: permit }
        }
        Record::BasePriority => sched::NtProcessSchedRequest::BasePriority { priority: word(0).min(u8::MAX as u32) as u8, may_increase: permit },
        Record::PriorityBoost => sched::NtProcessSchedRequest::PriorityBoost { disabled: word(0) != 0 },
        Record::StackAllocation => return INVALID_PARAMETER,
        Record::InstrumentationCallback => return SUCCESS,
        Record::MakeSystem => return make_system(cur, &target, info),
        Record::AccessToken => return set_access_token(cur, &target, quad(0)),
        Record::GrantAdminToken => { grant_admin_token(&target); return SUCCESS; }
    };
    sched_status(sched::apply_nt_process(&target.thread_group, request))
}

/// `ProcessAccessToken`: the process runs under the token the handle names
/// (needs `TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY`). # C: O(1)
fn set_access_token(cur: &Task, target: &Task, token: u64) -> u64 {
    match crate::nt_token::token_handle(cur, token, crate::nt_access::TOKEN_QUERY | crate::nt_access::TOKEN_ASSIGN_PRIMARY) {
        Ok((token, _)) => { sched::nt_object::set_process_token(&target.thread_group, token); SUCCESS }
        Err(status) => status,
    }
}

/// `ProcessWineGrantAdminToken`: a new primary token for the process's
/// identity holding Administrators, unsplit (default elevation, so
/// elevated). # C: O(groups)
fn grant_admin_token(target: &Task) {
    let token = sched::nt_object::process_token(target);
    let mut admin = sched::nt_object::NtToken::with_groups(token.uid(), token.gid(), &[ntsec::subject::ADMINISTRATORS_GID]);
    admin.set_elevation(sched::nt_object::TOKEN_ELEVATION_TYPE_DEFAULT);
    sched::nt_object::set_process_token(&target.thread_group, alloc::sync::Arc::new(admin));
}

/// `ProcessWineMakeProcessSystem` (`31fl§6`): the caller receives a
/// SYNCHRONIZE handle to the shared shutdown event, then the named process is
/// marked system. A new marking's released desktop user is consulted for the
/// desktop close like a detach.
/// # C: O(1) plus the close
fn make_system(cur: &Task, target: &Task, info: u64) -> u64 {
    let table = cur.thread_group.nt_handles();
    let Some(handle) = table.insert(sched::nt_object::shutdown_event(), crate::nt_access::SYNCHRONIZE) else { return NO_MEMORY; };
    if let sched::nt_object::Marking::Marked { released } = sched::nt_object::make_system(&target.thread_group) {
        if let Some(left) = released { crate::nt_window::desktop::close::after_detach(&left, &target.thread_group); }
    }
    if uaccess::put_user_u64(info, u64::from(handle.raw())).is_err() {
        let _ = table.close(handle);
        return super::status::ACCESS_VIOLATION;
    }
    SUCCESS
}

/// Process affinity is every thread's affinity. # C: O(threads)
fn set_affinity(target: &Task, mask: u64) -> u64 {
    let want = cpu::CpuMask::from_words(&[mask]);
    for task in threads_of(target) {
        if task.set_user_affinity(want).is_err() { return INVALID_PARAMETER; }
    }
    target.thread_group.set_nt_process_affinity(want);
    SUCCESS
}

/// Reserve a thread stack and return its base through the record.
/// # C: O(1) plus the reservation
fn stack_allocation(info: u64, length: u32) -> u64 {
    const PAGE_READWRITE: u32 = 0x04;
    let offset = match table::stack_allocation_offset(length) { Ok(offset) => offset as u64, Err(status) => return status };
    let Some(record) = info.checked_add(offset) else { return INVALID_PARAMETER; };
    let Ok(reserve) = uaccess::get_user_u64(record) else { return super::status::ACCESS_VIOLATION; };
    let Ok(zero_bits) = uaccess::get_user_u64(record + 8) else { return super::status::ACCESS_VIOLATION; };
    let Ok(cur) = caller() else { return INVALID_PARAMETER; };
    let Some(mm) = cur.clone_mm() else { return INVALID_PARAMETER; };
    // The stack is reserved the way the allocation service reserves any
    // region, under the record's zero-bits limit.
    use elf_load::nt_memory::request::{admit, MEM_RESERVE};
    let request = match admit(zero_bits, 0, reserve, MEM_RESERVE, PAGE_READWRITE, false) {
        Ok(request) => request,
        Err(refusal) => return crate::nt_memory_args::admission_refusal_status(refusal),
    };
    let Ok(protection) = elf_load::nt_memory::PageProtection::from_word(PAGE_READWRITE) else { return INVALID_PARAMETER; };
    let allocation = match elf_load::nt_memory::allocate_virtual(&mm, request, protection) {
        Ok(allocation) => allocation,
        Err(refusal) => return crate::nt_memory_args::allocation_refusal_status(refusal),
    };
    if uaccess::put_user_u64(record + 16, allocation.base.as_u64()).is_err() {
        let _ = elf_load::nt_memory::free(&mm, allocation);
        return super::status::ACCESS_VIOLATION;
    }
    SUCCESS
}

fn sched_class(class: table::sched_class::Class) -> sched::NtPriorityClass {
    use table::sched_class::Class;
    match class {
        Class::Idle => sched::NtPriorityClass::Idle, Class::BelowNormal => sched::NtPriorityClass::BelowNormal,
        Class::Normal => sched::NtPriorityClass::Normal, Class::AboveNormal => sched::NtPriorityClass::AboveNormal,
        Class::High => sched::NtPriorityClass::High, Class::Realtime => sched::NtPriorityClass::Realtime,
    }
}

/// Scheduler refusal to NTSTATUS. # C: O(1)
pub fn sched_status(result: Result<(), sched::NtSchedError>) -> u64 {
    match result {
        Ok(()) => SUCCESS,
        Err(sched::NtSchedError::InvalidPriority) => INVALID_PARAMETER,
        Err(sched::NtSchedError::PrivilegeNotHeld) => PRIVILEGE_NOT_HELD,
    }
}
