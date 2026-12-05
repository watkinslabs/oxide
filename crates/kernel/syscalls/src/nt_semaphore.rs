//! Native NT semaphore adapters over the scheduler's counting primitive.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtObjectCall};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_SEMAPHORE_LIMIT_EXCEEDED: u64 = 0xc000_0047;
use crate::nt_access::{SEMAPHORE, SEMAPHORE_MODIFY_STATE};

/// Dispatch named/unnamed semaphore creation and release using the canonical
/// scheduler-backed count and wakeup protocol. # C: O(1)
pub fn dispatch(call: NtCall) -> Option<u64> {
    let object = match syscall::nt::decode_object(call) {
        Ok(object @ (NtObjectCall::CreateSemaphore { .. } | NtObjectCall::ReleaseSemaphore { .. })) => object,
        _ => return None,
    };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let table = cur.thread_group.nt_handles();
    Some(match object {
        NtObjectCall::CreateSemaphore { handle, desired_access, attributes, .. } => {
            // The two counts are signed 32-bit values and the maximum is a
            // frame word, so the upper half of each is not part of the value;
            // reading whole words refused every semaphore a caller created.
            let counts = crate::nt_obj_sig::create_semaphore([call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4]);
            let (initial, maximum) = (counts.initial as i64, counts.maximum as i64);
            if initial < 0 || maximum <= 0 || initial > maximum { return Some(STATUS_INVALID_PARAMETER); }
            let Some(granted_access) = SEMAPHORE.grant(desired_access) else { return Some(STATUS_INVALID_PARAMETER); };
            crate::nt_named_object::create(&table, attributes, handle.as_u64(), table.new_semaphore(initial, maximum), granted_access)
        }
        NtObjectCall::ReleaseSemaphore { handle, count, previous } => {
            if count == 0 { return Some(STATUS_INVALID_PARAMETER); }
            let native = sched::nt_object::NtHandle::from_raw(handle);
            let Some(object) = table.get(native, SEMAPHORE_MODIFY_STATE) else {
                return Some(if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE });
            };
            if object.kind() != sched::nt_object::NtObjectType::Semaphore { return Some(STATUS_INVALID_HANDLE); }
            let Some(semaphore) = object.semaphore() else { return Some(STATUS_INVALID_HANDLE); };
            let Some(old) = semaphore.release(count) else { return Some(STATUS_SEMAPHORE_LIMIT_EXCEEDED); };
            if let Some(previous) = previous {
                if uaccess::put_user_u32(previous.as_u64(), old).is_err() { return Some(STATUS_INVALID_PARAMETER); }
            }
            STATUS_SUCCESS
        }
        _ => return None,
    })
}

