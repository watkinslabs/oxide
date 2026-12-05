//! Registry change notification owned by the native key object (`31ac§1`).

use alloc::{boxed::Box, sync::{Arc, Weak}, vec::Vec};
use super::*;

static WATCHED: sync::Spinlock<Vec<Weak<sched::nt_object::NtObject>>, sync::TaskList> = sync::Spinlock::new(Vec::new());

/// `NtNotifyChangeKey(key, event, apc, context, io, filter, subtree,
/// buffer, length, async)`. # C: one registry exchange, plus the wait
pub(super) fn notify_change_key(call: NtCall) -> u64 {
    let Some(tail) = stack_words::<4>(6) else { return STATUS_INVALID_PARAMETER; };
    notify(crate::nt_obj_sig::notify_change_key([call.args.a0, call.args.a1, call.args.a2,
        call.args.a3, call.args.a4, call.args.a5, tail[0], tail[1], tail[2], tail[3]]))
}

/// `NtNotifyChangeMultipleKeys(key, count, attributes, event, apc, context,
/// io, filter, subtree, buffer, length, async)`: the further keys are not
/// watched, as the object server watches only the first. # C: as `notify_change_key`
pub(super) fn notify_change_multiple_keys(call: NtCall) -> u64 {
    let Some(tail) = stack_words::<6>(6) else { return STATUS_INVALID_PARAMETER; };
    notify(crate::nt_obj_sig::notify_change_key([call.args.a0, call.args.a3, call.args.a4,
        call.args.a5, tail[0], tail[1], tail[2], tail[3], tail[4], tail[5]]))
}

fn stack_words<const N: usize>(first: usize) -> Option<[u64; N]> {
    let mut words = [0u64; N];
    for (index, word) in words.iter_mut().enumerate() { *word = crate::nt_dispatch::stack_argument(first + index)?; }
    Some(words)
}

/// Register one notification: the key handle needs `KEY_NOTIFY`, the
/// caller's event (asynchronous) `SYNCHRONIZE`; any filter is admitted. The
/// APC, output buffer and further keys are ignored, as the object server
/// ignores them. # C: one registry exchange, plus the wait
fn notify(request: crate::nt_obj_sig::NotifyChangeKey) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = current.thread_group.nt_handles();
    let handle = sched::nt_object::NtHandle::from_raw(request.key);
    let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Key), KEY_NOTIFY) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(key) = object.registry_key() else { return STATUS_OBJECT_TYPE_MISMATCH; };
    let mode = crate::nt_registry_policy::notify_event(request.asynchronous);
    // A synchronous request waits on a private event object of its own.
    let private = table.new_event(false, false);
    let event = match mode {
        crate::nt_registry_policy::NotifyEvent::Private => match private.event() { Some(event) => event, None => return STATUS_INVALID_PARAMETER },
        crate::nt_registry_policy::NotifyEvent::Caller => {
            let event_handle = sched::nt_object::NtHandle::from_raw(request.event);
            let event_object = match table.get_checked(event_handle, Some(sched::nt_object::NtObjectType::Event), SYNCHRONIZE_ACCESS) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
            let Some(event) = event_object.event() else { return STATUS_OBJECT_TYPE_MISMATCH; };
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
    key.add_watch(sched::nt_object::RegistryWatch::new(subscription, owner, table.id(), request.key, Box::new(move |end| match end {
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
    // A Linux signal cancels the request and restarts the call.
    let status = crate::nt_wait::wait(&current, alloc::vec![private], sched::nt_object::SelectOp::Any, false, None);
    match status {
        crate::nt_wait_handles::STATUS_WAIT_0 if request.io == 0 => STATUS_SUCCESS,
        crate::nt_wait_handles::STATUS_WAIT_0 => uaccess::get_user_u64(request.io).map_or(STATUS_ACCESS_VIOLATION, |status| status & u64::from(u32::MAX)),
        _ => { let _ = key.cancel(sched::nt_object::IoCancel::Process { pid: owner.pid, io_status: Some(request.io) }, STATUS_CANCELLED as u32); status }
    }
}

/// Cancel pending notifications for one native key object and issuer. # C: O(N_watches)
pub fn cancel(object: &sched::nt_object::NtObject, owner_pid: u32, owner_tid: u32, target_io_status: Option<u64>) -> bool {
    object.registry_key().is_some_and(|key| key.cancel(match target_io_status {
        Some(io_status) => sched::nt_object::IoCancel::Process { pid: owner_pid, io_status: Some(io_status) },
        None => sched::nt_object::IoCancel::Thread { pid: owner_pid, tid: owner_tid },
    }, STATUS_CANCELLED as u32))
}

/// After any registry mutation: complete every pending notification the
/// registry owner now reports, whichever process and handle registered it.
/// # C: one exchange per watched subscription
pub(super) fn notify_registry_key() {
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
