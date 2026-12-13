//! `NtSetInformationThread` executor: length, value, handle, then the
//! owning subsystem applies the value.

extern crate alloc;

use alloc::vec::Vec;
use sched::Task;

use super::contract::{decide, Class, Target};
use super::exec_common::{caller, read, system_affinity, thread, threads_of};
use super::handle::CURRENT_THREAD;
use super::process_set_exec::sched_status;
use super::status::{ACCESS_VIOLATION, INVALID_PARAMETER, SUCCESS};
use super::thread_set::{self as table, Record, TlsSlot};

/// Run one `NtSetInformationThread` call. # C: O(threads)
pub fn run(handle: u64, class: u32, info: u64, length: u32) -> u64 {
    let cur = match caller() { Ok(cur) => cur, Err(status) => return status };
    let (contract, record) = match table::class(class) {
        None => return table::DEFAULT_STATUS,
        Some(Class::Refused(status) | Class::Unsupported(status)) => return status,
        Some(Class::Decided(contract, record)) => (contract, record),
    };
    if record == Record::HideFromDebugger {
        if let Err(status) = table::hide_length(length) { return status; }
    }
    if record == Record::Wow64Context {
        if let Err(status) = super::thread_query::wow64_context_length(length) { return status; }
    }
    let decision = decide(contract, length, info == 0, handle == CURRENT_THREAD, |_| Ok(()));
    if decision.status != SUCCESS { return decision.status; }
    let bytes = match decision.transfer { Some(bytes) => match read(info, bytes as usize) { Ok(bytes) => bytes, Err(status) => return status }, None => Vec::new() };
    let word = |at: usize| bytes.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let quad = |at: usize| bytes.get(at..at + 8).map_or(0, |b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]));
    let half = |at: usize| bytes.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
    // Values the caller's side refuses before naming the thread.
    let mask = match record {
        Record::AffinityMask => match table::affinity(quad(0), system_affinity()) { Ok(mask) => mask, Err(status) => return status },
        Record::GroupInformation => match table::group_affinity(quad(0), half(8), [half(10), half(12), half(14)], system_affinity()) {
            Ok(mask) => mask, Err(status) => return status,
        },
        _ => 0,
    };
    match record {
        Record::Name | Record::NativeName => if let Err(status) = table::name_text(half(0), quad(8)) { return status; },
        Record::IdealProcessor => if let Err(status) = table::ideal_processor(word(0)) { return status; },
        Record::ZeroTlsCell => return zero_tls_cell(cur, word(0)),
        // Alignment faults are never raised to user mode on these machines,
        // throttling is advisory, and no ideal-processor preference exists.
        Record::AlignmentFaultFixup | Record::PowerThrottling => return SUCCESS,
        _ => {}
    }
    if record == Record::IdealProcessor { return SUCCESS; }
    let Target::Handle(access) = contract.target else { return INVALID_PARAMETER; };
    let target = match thread(cur, handle, access) { Ok(target) => target, Err(status) => return status };
    if matches!(record, Record::AffinityMask | Record::GroupInformation) {
        let process_mask = target.thread_group.leader_task()
            .map_or(system_affinity(), |leader| leader.affinity_snapshot().low_word());
        if mask & !process_mask != 0 { return INVALID_PARAMETER; }
    }
    if record == Record::ImpersonationToken { return impersonate(cur, &target, quad(0)); }
    let permit = cur.has_cap(sched::cap::SYS_NICE);
    let request = match record {
        Record::AffinityMask | Record::GroupInformation => {
            return match target.set_user_affinity(cpu::CpuMask::from_words(&[mask])) { Ok(_) => SUCCESS, Err(_) => INVALID_PARAMETER };
        }
        Record::HideFromDebugger => { target.nt_thread_info.hide_from_debugger(); return SUCCESS; }
        Record::StartAddress => { target.set_nt_start_address(quad(0)); return SUCCESS; }
        Record::Name => return set_name(&target, half(0), quad(8), true),
        Record::NativeName => return set_name(&target, half(0), quad(8), false),
        // A 32-bit context exists only for a 32-bit thread; none runs here.
        Record::Wow64Context => return INVALID_PARAMETER,
        Record::Priority => {
            let value = word(0) as i32;
            if !(1..=31).contains(&value) { return INVALID_PARAMETER; }
            sched::NtThreadSchedRequest::Priority { priority: value as u8, may_increase: permit }
        }
        Record::BasePriority => match i8::try_from(word(0) as i32) {
            Ok(relative) => sched::NtThreadSchedRequest::BasePriority(relative),
            Err(_) => return INVALID_PARAMETER,
        },
        Record::PriorityBoost => sched::NtThreadSchedRequest::PriorityBoost { disabled: word(0) != 0 },
        Record::ZeroTlsCell | Record::AlignmentFaultFixup | Record::PowerThrottling | Record::IdealProcessor | Record::ImpersonationToken => return SUCCESS,
    };
    sched_status(sched::apply_nt_thread(&target, request))
}

/// Replace a thread's description; the reference's own form also updates
/// the native diagnostic name, the native-only form updates just that.
/// # C: O(text)
/// `ThreadImpersonationToken`: the thread impersonates the token the handle
/// names (needs `TOKEN_IMPERSONATE`); a zero handle reverts it. # C: O(1)
fn impersonate(cur: &Task, target: &Task, token: u64) -> u64 {
    if token == 0 { sched::nt_object::set_thread_token(target, None); return SUCCESS; }
    match crate::nt_token::token_handle(cur, token, crate::nt_access::TOKEN_IMPERSONATE) {
        Ok((token, _)) => { sched::nt_object::set_thread_token(target, Some(token)); SUCCESS }
        Err(status) => status,
    }
}

fn set_name(task: &Task, bytes: u16, buffer: u64, description: bool) -> u64 {
    let mut text = alloc::vec![0u8; bytes as usize & !1];
    if !text.is_empty() && uaccess::copy_from_user(&mut text, buffer).is_err() { return ACCESS_VIOLATION; }
    let units: Vec<u16> = text.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    if description { task.set_nt_description(&units); } else {
        task.set_comm_raw(alloc::string::String::from_utf16_lossy(&units).as_bytes());
    }
    SUCCESS
}

/// Clear one TLS index in every thread of the caller's process.
/// # C: O(threads)
fn zero_tls_cell(cur: &Task, index: u32) -> u64 {
    let slot = match table::tls_slot(index) { Ok(slot) => slot, Err(status) => return status };
    let Some(leader) = cur.thread_group.leader_task().or_else(|| sched::registry::lookup(cur.tid)) else { return INVALID_PARAMETER; };
    for task in threads_of(&leader) {
        let teb = task.nt_teb();
        if teb == 0 { continue; }
        let address = match slot {
            TlsSlot::Fixed(offset) => teb.checked_add(offset),
            TlsSlot::Expansion(offset) => match uaccess::get_user_u64(teb + table::TEB_TLS_EXPANSION_OFFSET) {
                Ok(0) | Err(_) => None,
                Ok(slots) => slots.checked_add(offset),
            },
        };
        if let Some(address) = address {
            if uaccess::put_user_u64(address, 0).is_err() { return INVALID_PARAMETER; }
        }
    }
    SUCCESS
}
