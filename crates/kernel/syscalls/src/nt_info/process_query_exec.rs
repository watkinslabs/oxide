//! `NtQueryInformationProcess` executor: runs the class table's contract
//! and produces each record from the kernel owner of its state.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use sched::Task;

use super::contract::{decide, Class, Decision, Length};
use super::exec_common::{caller, counter_hz, finish, nt_time_of_boottime, process, report, system_affinity, threads_of};
use super::handle::CURRENT_PROCESS;
use super::process_query::{self as table, Record};
use super::records;
use super::status::{DATATYPE_MISALIGNMENT, PORT_NOT_SET};

/// Run one `NtQueryInformationProcess` call. # C: O(record)
pub fn run(handle: u64, class: u32, info: u64, length: u32, ret_len: u64) -> u64 {
    let cur = match caller() { Ok(cur) => cur, Err(status) => return status };
    let (contract, record) = match table::class(class) {
        None => return report(ret_len, Some(0), table::DEFAULT_STATUS),
        Some(Class::Refused(status) | Class::Unsupported(status)) => return report(ret_len, Some(0), status),
        Some(Class::Decided(contract, record)) => (contract, record),
    };
    if record == Record::DebugObjectHandle {
        if table::debug_object_misaligned(info, length) { return DATATYPE_MISALIGNMENT; }
        if ret_len != 0 && uaccess::get_user_u32(ret_len).and_then(|v| uaccess::put_user_u32(ret_len, v)).is_err() {
            return super::status::ACCESS_VIOLATION;
        }
    }
    let mut target: Option<Arc<Task>> = None;
    let decision = decide(contract, length, info == 0, handle == CURRENT_PROCESS, |access| {
        target = Some(process(cur, handle, access)?);
        Ok(())
    });
    if decision.transfer.is_none() { return report(ret_len, decision.reported, decision.status); }
    let target = match target.or_else(|| cur.thread_group.leader_task()).or_else(|| sched::registry::lookup(cur.tid)) {
        Some(target) => target, None => return super::status::INVALID_HANDLE,
    };
    if contract.length == Length::Variable {
        return super::process_image_exec::variable(record, cur, &target, info, length, ret_len);
    }
    let (bytes, status) = produce(record, cur, &target);
    let decision = match status { Some(status) => Decision { status, ..decision }, None => decision };
    finish(decision, info, ret_len, &bytes)
}

fn produce(record: Record, cur: &Task, target: &Task) -> (Vec<u8>, Option<u64>) {
    let group = &target.thread_group;
    let config = group.nt_sched_config();
    let affinity = target.thread_group.nt_process_affinity().low_word() & system_affinity();
    let bytes: Vec<u8> = match record {
        Record::Basic => {
            let exit = group.nt_exit_code.get().unwrap_or(records::STILL_ACTIVE);
            records::process_basic(exit, target.nt_peb(), affinity, config.base_priority as i32,
                u64::from(sched::nt_cid::process_id(group)), super::exec_common::parent_id(&target) as u64).to_vec()
        }
        Record::QuotaLimits => records::quota_limits().to_vec(),
        Record::IoCounters => {
            let mut io = records::Io::default();
            for task in threads_of(target) {
                io.reads += task.io_syscr.load(Ordering::Relaxed);
                io.writes += task.io_syscw.load(Ordering::Relaxed);
                io.read_bytes += task.io_rchar.load(Ordering::Relaxed);
                io.write_bytes += task.io_wchar.load(Ordering::Relaxed);
            }
            records::io_counters(io).to_vec()
        }
        Record::VmCounters => match target.clone_mm() {
            Some(mm) => crate::nt_process_vm_counters::encode(&mm.accounting_snapshot()).to_vec(),
            None => alloc::vec![0u8; table::VM_COUNTERS_EX_BYTES as usize],
        },
        Record::Times => {
            let (user, system) = group.cpu_sample();
            records::times(nt_time_of_boottime(target.start_boottime_ns), 0,
                records::ticks_100ns(system), records::ticks_100ns(user)).to_vec()
        }
        // A debugged process reports a port of all ones and hands out a handle
        // to its debug object; its flags say whether its children are debugged.
        Record::DebugPort => if sched::nt_object::debug_object(group).is_some() { u64::MAX } else { 0 }.to_le_bytes().to_vec(),
        Record::DebugObjectHandle => {
            let handle = sched::nt_object::debug_object(group).and_then(|debug| debug.object())
                .and_then(|object| cur.thread_group.nt_handles().insert(object, crate::nt_access::DEBUG_ALL_ACCESS));
            return match handle { Some(handle) => (u64::from(handle.raw()).to_le_bytes().to_vec(), None), None => (0u64.to_le_bytes().to_vec(), Some(PORT_NOT_SET)) };
        }
        Record::DebugFlags => u32::from(sched::nt_object::debugs_children(group)).to_le_bytes().to_vec(),
        Record::HardErrorMode => cur.thread_group.nt_hard_error_mode.load(Ordering::Acquire).to_le_bytes().to_vec(),
        Record::PriorityClass => records::priority_class(config.foreground, priority_class_wire(config.class)).to_vec(),
        Record::HandleCount => group.nt_handles().live_handle_count().to_le_bytes().to_vec(),
        Record::AffinityMask => affinity.to_le_bytes().to_vec(),
        Record::PriorityBoost => (config.boost_disabled as u32).to_le_bytes().to_vec(),
        Record::Session => records::SESSION_ID.to_le_bytes().to_vec(),
        // Every NT process here runs its native machine; none is emulated.
        Record::Wow64 => 0u64.to_le_bytes().to_vec(),
        Record::ExecuteFlags => records::NATIVE_EXECUTE_FLAGS.to_le_bytes().to_vec(),
        Record::Cookie => records::cookie(cookie_seed(), target.nt_peb()).to_le_bytes().to_vec(),
        Record::ImageInformation => match super::process_image_exec::image_information(target) {
            Ok(record) => record.to_vec(),
            Err(status) => return (Vec::new(), Some(status)),
        },
        Record::CycleTime => {
            let (user, system) = group.cpu_sample();
            records::cycle_time(user + system, counter_hz()).to_vec()
        }
        Record::ImageFileName | Record::ImageFileNameWin32 | Record::HandleTable | Record::CommandLine => Vec::new(),
    };
    (bytes, None)
}

/// Wire value of the scheduler's priority class. # C: O(1)
pub fn priority_class_wire(class: sched::NtPriorityClass) -> u8 {
    use super::process_set::sched_class::{encode, Class};
    encode(match class {
        sched::NtPriorityClass::Idle => Class::Idle, sched::NtPriorityClass::BelowNormal => Class::BelowNormal,
        sched::NtPriorityClass::Normal => Class::Normal, sched::NtPriorityClass::AboveNormal => Class::AboveNormal,
        sched::NtPriorityClass::High => Class::High, sched::NtPriorityClass::Realtime => Class::Realtime,
    })
}

/// The kernel-wide secret a process's pointer-obfuscation cookie derives
/// from; drawn once. # C: O(1)
fn cookie_seed() -> u64 {
    use core::sync::atomic::AtomicU64;
    static SEED: AtomicU64 = AtomicU64::new(0);
    let seen = SEED.load(Ordering::Acquire);
    if seen != 0 { return seen; }
    let mut bytes = [0u8; 8];
    crng::fill(&mut bytes);
    let drawn = u64::from_ne_bytes(bytes) | 1;
    match SEED.compare_exchange(0, drawn, Ordering::AcqRel, Ordering::Acquire) { Ok(_) => drawn, Err(existing) => existing }
}
