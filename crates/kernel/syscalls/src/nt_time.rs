//! Native Windows `TIME_FIELDS` conversion over user memory.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};
use crate::nt_time_common::NT_EPOCH_100NS;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
const QPC_FREQUENCY: u64 = 10_000_000;

pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == NtService::NtQueryPerformanceCounter {
        let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
        if !cur.is_nt_personality() || call.args.a0 == 0 { return Some(STATUS_INVALID_PARAMETER); }
        if uaccess::put_user_u64(call.args.a0, timekeeper::monotonic_ns() / 100).is_err() { return Some(STATUS_INVALID_PARAMETER); }
        if call.args.a1 != 0 && uaccess::put_user_u64(call.args.a1, QPC_FREQUENCY).is_err() { return Some(STATUS_INVALID_PARAMETER); }
        return Some(STATUS_SUCCESS);
    }
    if call.service == NtService::NtDelayExecution {
        // A delay is a select naming no object: only the deadline, or a user
        // APC when alertable, ends it; its expiry is success.
        let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
        if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
        let timeout = if call.args.a1 == 0 { None } else {
            match syscall::UserPtr::<i64>::new(call.args.a1) { Ok(pointer) => Some(pointer), Err(_) => return Some(STATUS_INVALID_PARAMETER) }
        };
        let status = crate::nt_wait::wait(&cur, alloc::vec::Vec::new(), sched::nt_object::SelectOp::Any, crate::nt_wait_handles::alertable(call.args.a0), timeout);
        return Some(if status == crate::nt_wait_handles::STATUS_TIMEOUT { STATUS_SUCCESS } else { status });
    }
    if call.service == NtService::NtConvertBetweenAuxiliaryCounterAndPerformanceCounter {
        let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
        if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
        return Some(if call.args.a1 == 0 { STATUS_ACCESS_VIOLATION } else { STATUS_NOT_SUPPORTED });
    }
    if call.service == NtService::QuerySystemTime {
        let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
        if !cur.is_nt_personality() || call.args.a0 == 0 { return Some(STATUS_INVALID_PARAMETER); }
        let value = NT_EPOCH_100NS.saturating_add(timekeeper::realtime_ns() / 100);
        if uaccess::put_user_u64(call.args.a0, value).is_err() { return Some(STATUS_INVALID_PARAMETER); }
        return Some(STATUS_SUCCESS);
    }
    None
}









