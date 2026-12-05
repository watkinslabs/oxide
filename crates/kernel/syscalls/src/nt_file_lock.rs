//! `NtLockFile` / `NtUnlockFile` over the inode-owned NT lock state
//! (kept with the record locks in `vfs::FileLockContext`, so they and
//! `fcntl` locks of other owners refuse each other), owned per open by the NT file object
//! (`sched::nt_object::NtFileOpen`).
//!
//! Order: the range pointers, the handle (no access right is required),
//! a file object, the range. A request that does not wait is refused with
//! `STATUS_FILE_LOCK_CONFLICT`; one that waits on an overlapped handle
//! returns `STATUS_PENDING` and reports its grant through the I/O status,
//! event, APC or completion port; one on a synchronous handle sleeps until
//! granted. Success with no wait sets the caller's event.

#![cfg(target_os = "oxide-kernel")]

use alloc::{boxed::Box, sync::Arc};
use syscall::nt::{NtCall, NtService};
use sync::{Spinlock, TaskList as LockSlotClass};
use vfs::{NtLockGrant as WindowsLockGrant, NtLockRange as WindowsLockRange};

const STATUS_SUCCESS: u64 = 0;
const STATUS_PENDING: u64 = 0x0000_0103;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const EVENT_MODIFY_STATE: u32 = 0x0002;

/// Claim the two byte-range-lock services in the Windows calling convention:
/// ten arguments for the lock, five for the unlock, with the byte range and
/// the lock key arriving as pointers and the wait and share modes as one-byte
/// flags in the caller's own frame. # C: O(locks on the inode)
pub fn dispatch_native(call: NtCall) -> Option<u64> {
    match call.service {
        NtService::LockFile => Some(lock(call)),
        NtService::UnlockFile => Some(unlock(call)),
        _ => None,
    }
}

fn frame_tail<const N: usize>(first: usize) -> Option<[u64; N]> {
    let mut tail = [0u64; N];
    let mut index = 0;
    while index < N {
        tail[index] = crate::nt_dispatch::stack_argument(first + index)?;
        index += 1;
    }
    Some(tail)
}

/// Handle, then the NT file object behind it. # C: O(1)
fn file_object(cur: &sched::Task, raw: u32) -> Result<Arc<sched::nt_object::NtObject>, u64> {
    let object = cur.thread_group.nt_handles().get_checked(sched::nt_object::NtHandle::from_raw(raw), None, 0).map_err(|error| u64::from(error.status()))?;
    if object.file_open().is_none() { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
    Ok(object)
}

fn range(offset_ptr: u64, count_ptr: u64) -> Result<(u64, u64), u64> {
    let (Ok(offset), Ok(count)) = (uaccess::get_user_u64(offset_ptr), uaccess::get_user_u64(count_ptr)) else { return Err(STATUS_ACCESS_VIOLATION); };
    vfs::nt_lock_range(offset, count).map_err(u64::from)
}

fn lock(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(tail) = frame_tail::<4>(6) else { return STATUS_INVALID_PARAMETER; };
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::file_lock(args, tail) else { return STATUS_ACCESS_VIOLATION; };
    let object = match file_object(&cur, request.file) { Ok(object) => object, Err(status) => return status };
    let (start, end) = match range(request.offset_ptr, request.count_ptr) { Ok(range) => range, Err(status) => return status };
    let Some(locks) = object.file_open() else { return STATUS_OBJECT_TYPE_MISMATCH; };
    let pid = cur.thread_group.leader_pid().tid;
    let wanted = WindowsLockRange { fd: locks.open(), pid, shared: !request.exclusive, start, end };
    locks.note_process(pid);
    let report = crate::nt_io_report::IoReport { event: request.event, apc: request.apc, apc_context: request.apc_context, io_status: request.io_status, buffer: 0 };
    if request.dont_wait {
        return match locks.context().nt_lock(wanted, None) {
            WindowsLockGrant::Granted => granted_now(&cur, report),
            _ => u64::from(vfs::STATUS_FILE_LOCK_CONFLICT),
        };
    }
    if object.overlapped() == Some(true) {
        let Some(delivery) = crate::nt_io_report::Delivery::new(&cur, &object, report) else { return STATUS_INVALID_PARAMETER; };
        delivery.arm();
        let pending: Arc<Spinlock<Option<crate::nt_io_report::Delivery>, LockSlotClass>> = Arc::new(Spinlock::new(Some(delivery)));
        let later = Arc::clone(&pending);
        return match locks.context().nt_lock(wanted, Some(Box::new(move |status| {
            if let Some(delivery) = later.lock().take() { delivery.deliver(status, 0, &[]); }
        }))) {
            WindowsLockGrant::Granted => match pending.lock().take() { Some(delivery) => { delivery.deliver_immediate(0, 0, &[]); STATUS_SUCCESS } None => STATUS_SUCCESS },
            WindowsLockGrant::Queued(_) => STATUS_PENDING,
            WindowsLockGrant::Conflict => u64::from(vfs::STATUS_FILE_LOCK_CONFLICT),
        };
    }
    wait_granted(&cur, locks, wanted, report)
}

/// A synchronous waiter sleeps until its queued request is granted; a Linux
/// signal withdraws it and restarts the call. # Sleeps: yes
fn wait_granted(cur: &sched::Task, locks: &sched::nt_object::NtFileOpen, wanted: WindowsLockRange, report: crate::nt_io_report::IoReport) -> u64 {
    let list = Arc::new(sched::live::WaitList::new());
    let slot: Arc<Spinlock<Option<u32>, LockSlotClass>> = Arc::new(Spinlock::new(None));
    let (filled, woken) = (Arc::clone(&slot), Arc::clone(&list));
    let id = match locks.context().nt_lock(wanted, Some(Box::new(move |status| { *filled.lock() = Some(status); woken.wake_all(); }))) {
        WindowsLockGrant::Granted => return granted_now(cur, report),
        WindowsLockGrant::Queued(id) => id,
        WindowsLockGrant::Conflict => return u64::from(vfs::STATUS_FILE_LOCK_CONFLICT),
    };
    // SAFETY: NT dispatch is process context holding no lock; the list and
    // slot are owned here and by the queued completion.
    let outcome = unsafe { sched::live::wait_event_interruptible(&list, || slot.lock().is_some()) };
    if outcome == sched::WaitOutcome::Interrupted && locks.context().nt_withdraw(id) { return syscall::restart::restart_nointr() as u64; }
    let status = *slot.lock();
    match status { Some(status) if u64::from(status) == STATUS_SUCCESS => granted_now(cur, report), Some(status) => u64::from(status), None => STATUS_INVALID_PARAMETER }
}

/// A lock held before the service returns: success through the status
/// block, and the caller's event set. # C: O(1)
fn granted_now(cur: &sched::Task, report: crate::nt_io_report::IoReport) -> u64 {
    if report.io_status != 0 { crate::nt_file::write_io_status(report.io_status, STATUS_SUCCESS, 0); }
    if report.event != 0 && report.event <= u32::MAX as u64 {
        if let Some(object) = cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(report.event as u32), EVENT_MODIFY_STATE) {
            if let Some(event) = object.event() { event.set(); }
        }
    }
    STATUS_SUCCESS
}

fn unlock(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::file_unlock(args) else { return STATUS_ACCESS_VIOLATION; };
    let object = match file_object(&cur, request.file) { Ok(object) => object, Err(status) => return status };
    let (start, end) = match range(request.offset_ptr, request.count_ptr) { Ok(range) => range, Err(status) => return status };
    let Some(locks) = object.file_open() else { return STATUS_OBJECT_TYPE_MISMATCH; };
    let status = match locks.context().nt_unlock(locks.open(), start, end) { Ok(()) => STATUS_SUCCESS, Err(status) => u64::from(status) };
    if request.io_status != 0 { crate::nt_file::write_io_status(request.io_status, status, 0); }
    status
}
