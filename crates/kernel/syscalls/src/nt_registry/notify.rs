//! Registry change notification owned by the native key object (`31ac§1`).

use alloc::{boxed::Box, sync::{Arc, Weak}, vec::Vec};
use super::*;

static WATCHED: sync::Spinlock<Vec<Weak<sched::nt_object::NtObject>>, sync::TaskList> = sync::Spinlock::new(Vec::new());

pub(super) fn notify_change_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(subtree) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(buffer) = crate::nt_dispatch::stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
    let Some(length) = crate::nt_dispatch::stack_argument(8) else { return STATUS_INVALID_PARAMETER; };
    let Some(asynchronous) = crate::nt_dispatch::stack_argument(9) else { return STATUS_INVALID_PARAMETER; };
    let request = crate::nt_obj_sig::notify_change_key([call.args.a0, call.args.a1, call.args.a2,
        call.args.a3, call.args.a4, call.args.a5, subtree, buffer, length, asynchronous]);
    if request.apc != 0 || request.apc_context != 0 || request.io == 0 { return STATUS_INVALID_PARAMETER; }
    if !crate::nt_registry_policy::supported_request(request.apc, request.apc_context, request.io, request.buffer, request.length, request.filter) {
        return STATUS_NOT_IMPLEMENTED;
    }
    let table = current.thread_group.nt_handles();
    let handle = sched::nt_object::NtHandle::from_raw(request.key);
    let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Key), KEY_NOTIFY) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(key) = object.registry_key() else { return STATUS_OBJECT_TYPE_MISMATCH; };
    let mode = crate::nt_registry_policy::notify_event(request.asynchronous);
    let event = match mode {
        crate::nt_registry_policy::NotifyEvent::Private => sched::nt_object::NtEvent::new_shared(false, false),
        crate::nt_registry_policy::NotifyEvent::Caller => {
            let event_handle = sched::nt_object::NtHandle::from_raw(request.event);
            let Some(event_object) = table.get(event_handle, SYNCHRONIZE_ACCESS) else {
                return if table.contains(event_handle) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_PARAMETER };
            };
            let Some(event) = event_object.event() else { return STATUS_INVALID_PARAMETER; };
            event
        }
    };
    let Some(Reply::Subscription(subscription)) = transact_key(&key, &frame_subscribe(key.remote(), request.filter as u64, request.subtree)) else { return STATUS_UNSUCCESSFUL; };
    let report = crate::nt_io_report::IoReport { event: 0, apc: 0, apc_context: 0, io_status: request.io, buffer: 0 };
    let Some(delivery) = crate::nt_io_report::Delivery::with_event(&current, event.clone(), report) else {
        let _ = transact_key(&key, &frame_key(registry_wire::UNSUBSCRIBE, subscription)); return STATUS_INVALID_PARAMETER;
    };
    delivery.arm();
    let transport = key.transport(); let unsubscribe = frame_key(registry_wire::UNSUBSCRIBE, subscription);
    let owner = sched::nt_object::IoOwner { pid: current.thread_group.leader_pid().tid, tid: current.tid, io_status: request.io };
    key.add_watch(sched::nt_object::RegistryWatch::new(subscription, owner, Box::new(move |end| match end {
        sched::nt_object::RegistryWatchEnd::Notification => delivery.deliver(STATUS_SUCCESS as u32, 0, &[]),
        sched::nt_object::RegistryWatchEnd::Status(status) => { delivery.deliver(status, 0, &[]); let _ = transport.transact(&unsubscribe); }
    })));
    {
        // The index guard is a spinlock: it must be gone before a synchronous
        // request sleeps on its private event below.
        let mut watched = WATCHED.lock(); watched.retain(|entry| entry.strong_count() != 0);
        if !watched.iter().any(|entry| core::ptr::eq(entry.as_ptr(), Arc::as_ptr(&object))) { watched.push(Arc::downgrade(&object)); }
    }
    if mode == crate::nt_registry_policy::NotifyEvent::Caller { return STATUS_PENDING; }
    // SAFETY: NT dispatch is process context holding no spinlock; the Arc
    // keeps this private event alive for the complete wait.
    match unsafe { event.wait(0, timekeeper::monotonic_ns) } {
        sched::WaitOutcome::Ready => uaccess::get_user_u64(request.io).map_or(STATUS_ACCESS_VIOLATION, |status| status & u64::from(u32::MAX)),
        _ => { let _ = key.cancel(sched::nt_object::IoCancel::Process { pid: owner.pid, io_status: Some(request.io) }, STATUS_CANCELLED as u32); STATUS_CANCELLED }
    }
}

/// Cancel pending notifications for one native key object and issuer. # C: O(N_watches)
pub fn cancel(object: &sched::nt_object::NtObject, owner_pid: u32, owner_tid: u32, target_io_status: Option<u64>) -> bool {
    object.registry_key().is_some_and(|key| key.cancel(match target_io_status {
        Some(io_status) => sched::nt_object::IoCancel::Process { pid: owner_pid, io_status: Some(io_status) },
        None => sched::nt_object::IoCancel::Thread { pid: owner_pid, tid: owner_tid },
    }, STATUS_CANCELLED as u32))
}

pub(super) fn notify_registry_key(_change: u64) {
    let objects: Vec<Arc<sched::nt_object::NtObject>> = {
        let mut watched = WATCHED.lock(); watched.retain(|entry| entry.strong_count() != 0);
        watched.iter().filter_map(Weak::upgrade).collect()
    };
    for object in objects {
        let Some(key) = object.registry_key() else { continue };
        for subscription in key.subscriptions() {
            if matches!(transact_key(&key, &frame_key(registry_wire::POLL_SUBSCRIPTION, subscription)), Some(Reply::Notification)) {
                let _ = key.notify(subscription);
            }
        }
    }
}
