//! `NtQueryInformationThread` executor: runs the class table's contract
//! and produces each record from the scheduler's state for the thread.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use sched::Task;

use super::contract::{decide, Class, Decision, Length};
use super::exec_common::{caller, finish, nt_time_of_boottime, report, system_affinity, thread, threads_of};
use super::handle::CURRENT_THREAD;
use super::records;
use super::status::{INVALID_PARAMETER, SUCCESS};
use super::thread_query::{self as table, Record};

/// Run one `NtQueryInformationThread` call. # C: O(record)
pub fn run(handle: u64, class: u32, info: u64, length: u32, ret_len: u64) -> u64 {
    let cur = match caller() { Ok(cur) => cur, Err(status) => return status };
    let (contract, record) = match table::class(class) {
        None => return table::DEFAULT_STATUS,
        Some(Class::Refused(status) | Class::Unsupported(status)) => return status,
        Some(Class::Decided(contract, record)) => (contract, record),
    };
    if record == Record::HideFromDebugger && ret_len != 0
        && uaccess::get_user_u32(ret_len).and_then(|value| uaccess::put_user_u32(ret_len, value)).is_err() {
        return super::status::ACCESS_VIOLATION;
    }
    if record == Record::Wow64Context {
        if let Err(status) = table::wow64_context_length(length) { return status; }
    }
    let mut target: Option<Arc<Task>> = None;
    let decision = decide(contract, length, info == 0, handle == CURRENT_THREAD, |access| {
        target = Some(thread(cur, handle, access)?);
        Ok(())
    });
    if decision.status != SUCCESS || (decision.transfer.is_none() && record != Record::AmILastThread) || contract.length == Length::Variable {
        return match (record, &target) {
            (Record::Name, Some(target)) if decision.status == SUCCESS => name(target, info, length, ret_len),
            // A 32-bit context exists only for a 32-bit thread; none runs here.
            (Record::Wow64Context, Some(_)) if decision.status == SUCCESS => INVALID_PARAMETER,
            _ => report(ret_len, decision.reported, decision.status),
        };
    }
    let target = match target.or_else(|| sched::registry::lookup(cur.tid)) { Some(target) => target, None => return INVALID_PARAMETER };
    let bytes = produce(record, &target);
    finish(Decision { ..decision }, info, ret_len, &bytes)
}

fn exit_status(task: &Task) -> u32 { task.nt_termination.reported_exit_code().unwrap_or(records::STILL_ACTIVE) }

fn produce(record: Record, task: &Task) -> Vec<u8> {
    let affinity = task.affinity_snapshot().low_word() & system_affinity();
    let word = |value: u32| value.to_le_bytes().to_vec();
    match record {
        Record::Basic => {
            let nt = task.nt_sched_snapshot();
            records::thread_basic(exit_status(task), task.nt_teb(), u64::from(sched::nt_cid::process_id(&task.thread_group)),
                u64::from(sched::nt_cid::thread_id(task)), affinity, task.nt_current_priority() as i32, nt.relative_priority as i32).to_vec()
        }
        Record::Times => records::times(nt_time_of_boottime(task.start_boottime_ns), 0,
            records::ticks_100ns(task.stime_ns.load(Ordering::Relaxed)), records::ticks_100ns(task.utime_ns.load(Ordering::Relaxed))).to_vec(),
        Record::AffinityMask => affinity.to_le_bytes().to_vec(),
        Record::StartAddress => task.nt_start_address().to_le_bytes().to_vec(),
        Record::GroupInformation => records::group_affinity(affinity).to_vec(),
        Record::AmILastThread => {
            // System threads do not count toward the process's last thread (`31n§2`).
            let live = threads_of(task).iter().filter(|member| !matches!(member.state(), sched::TaskState::Zombie)
                && !member.nt_native_thread.lock().system_thread()).count();
            word((live == 1) as u32)
        }
        Record::IsIoPending => word(task.core.in_iowait.load(Ordering::Acquire) as u32),
        // The NT thread object is signalled when termination completes, before
        // the scheduler necessarily publishes/reaps the Linux-shaped Zombie.
        Record::IsTerminated => word(task.nt_termination.is_complete() as u32),
        Record::SuspendCount => word(task.nt_suspend_count.load(Ordering::Acquire)),
        Record::HideFromDebugger => alloc::vec![task.nt_thread_info.debugger_hidden() as u8],
        Record::PriorityBoost => word(task.nt_sched_snapshot().boost_disabled as u32),
        // No ideal-processor preference is tracked: processor 0 of group 0.
        Record::IdealProcessorEx => alloc::vec![0u8; table::PROCESSOR_NUMBER_BYTES as usize],
        Record::Name | Record::Wow64Context => Vec::new(),
    }
}

/// `THREAD_NAME_INFORMATION`: the text follows the string header; a
/// description that does not fit is `BUFFER_TOO_SMALL` reporting its size.
/// # C: O(description)
fn name(task: &Task, info: u64, length: u32, ret_len: u64) -> u64 {
    const HEADER: u32 = 16;
    let units = task.nt_thread_info.description();
    let text: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let bytes = text.len() as u32;
    let required = HEADER + bytes;
    if info == 0 || length.saturating_sub(HEADER) < bytes {
        return report(ret_len, Some(required), super::status::BUFFER_TOO_SMALL);
    }
    let mut out = records::unicode_header(bytes as u16, bytes as u16, info + HEADER as u64).to_vec();
    out.extend_from_slice(&text);
    if uaccess::copy_to_user(info, &out).is_err() { return super::status::ACCESS_VIOLATION; }
    report(ret_len, Some(required), SUCCESS)
}
