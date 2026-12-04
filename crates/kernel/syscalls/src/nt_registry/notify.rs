//! Registry change notification (`NtNotifyChangeKey`): watches owned by the
//! key object, issuing thread and IOSB (`31ac§1`). An asynchronous request
//! signals the caller's event; a synchronous one waits on a private event
//! before returning, as the NT contract defines.

use super::*;

/// One pending notification. `delivery` reports into the issuing process,
/// whichever task closes the key or changes the value.
struct RegistryWatch { key: u64, subscription: u64, owner_tid: u32, io_status: u64, delivery: crate::nt_io_report::Delivery }
static REGISTRY_WATCHES: sync::Spinlock<Vec<RegistryWatch>, sync::TaskList> = sync::Spinlock::new(Vec::new());

pub(super) fn notify_change_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(subtree) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(buffer) = crate::nt_dispatch::stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
    let Some(length) = crate::nt_dispatch::stack_argument(8) else { return STATUS_INVALID_PARAMETER; };
    let Some(asynchronous) = crate::nt_dispatch::stack_argument(9) else { return STATUS_INVALID_PARAMETER; };
    let request = crate::nt_obj_sig::notify_change_key([call.args.a0, call.args.a1, call.args.a2,
        call.args.a3, call.args.a4, call.args.a5, subtree, buffer, length, asynchronous]);
    if request.apc != 0 || request.apc_context != 0 || request.io == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // The current registry owner exposes value mutation notifications only.
    // Rejecting the other filters is important: a pending request must never
    // claim completion for a mutation it cannot observe.
    if !crate::nt_registry_policy::supported_request(request.apc, request.apc_context, request.io, request.buffer, request.length, request.filter) {
        return STATUS_NOT_IMPLEMENTED;
    }
    let key = request.key;
    let table = current.thread_group.nt_handles();
    let Some(key_object) = table.get(sched::nt_object::NtHandle::from_raw(key), KEY_NOTIFY) else { return STATUS_ACCESS_DENIED; };
    if key_object.kind() != sched::nt_object::NtObjectType::Key { return STATUS_INVALID_PARAMETER; }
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
    let Some(Reply::Subscription(subscription)) = transact(&frame_subscribe(key_object.id(), request.filter as u64, request.subtree)) else { return STATUS_UNSUCCESSFUL; };
    let report = crate::nt_io_report::IoReport { event: 0, apc: 0, apc_context: 0, io_status: request.io, buffer: 0 };
    let Some(delivery) = crate::nt_io_report::Delivery::with_event(&current, event.clone(), report) else { unsubscribe(subscription); return STATUS_INVALID_PARAMETER; };
    delivery.arm();
    REGISTRY_WATCHES.lock().push(RegistryWatch { key: key_object.id(), subscription, owner_tid: current.tid, io_status: request.io, delivery });
    if mode == crate::nt_registry_policy::NotifyEvent::Caller { return STATUS_PENDING; }
    // A synchronous request returns the status its completion wrote, after
    // the private event is set. A wait broken by the thread's termination
    // cancels the watch it registered.
    // SAFETY: NT dispatch is process context holding no spinlock; the Arc keeps the private event alive across the sleep.
    match unsafe { event.wait(0, timekeeper::monotonic_ns) } {
        sched::WaitOutcome::Ready => uaccess::get_user_u64(request.io).map_or(STATUS_ACCESS_VIOLATION, |status| status & u64::from(u32::MAX)),
        _ => { let _ = finish_watches(key_object.id(), Some(current.tid), Some(request.io), STATUS_CANCELLED); STATUS_CANCELLED }
    }
}

/// Cancel pending notifications for one native key object and issuing thread.
/// # C: O(N_watches)
pub fn cancel(key: u64, owner_tid: u32, target_io_status: Option<u64>) -> bool {
    finish_watches(key, Some(owner_tid), target_io_status, STATUS_CANCELLED)
}

/// Complete notifications before the final NT key object reference is closed.
/// # C: O(N_watches)
pub fn close_watches(key: u64) { let _ = finish_watches(key, None, None, STATUS_HANDLES_CLOSED); }

fn finish_watches(key: u64, owner_tid: Option<u32>, target_io_status: Option<u64>, status: u64) -> bool {
    let mut watches = REGISTRY_WATCHES.lock();
    let mut finished_watches = Vec::new();
    let mut index = 0;
    while index < watches.len() {
        let watch = &watches[index];
        if watch.key != key || owner_tid.is_some_and(|tid| watch.owner_tid != tid)
            || target_io_status.is_some_and(|target| watch.io_status != target) {
            index += 1;
            continue;
        }
        finished_watches.push(watches.remove(index));
    }
    drop(watches);
    let finished = !finished_watches.is_empty();
    for watch in finished_watches {
        let subscription = watch.subscription;
        watch.delivery.deliver(status as u32, 0, &[]);
        unsubscribe(subscription);
    }
    finished
}

pub(super) fn notify_registry_key(key: u64, _change: u64) {
    let mut index = 0;
    loop {
        let subscription = {
            let watches = REGISTRY_WATCHES.lock();
            watches.iter().skip(index).find(|watch| watch.key == key).map(|watch| watch.subscription)
        };
        let Some(subscription) = subscription else { break };
        let notified = matches!(transact(&frame_key(registry_wire::POLL_SUBSCRIPTION, subscription)), Some(Reply::Notification));
        if !notified { index += 1; continue; }
        let watch = {
            let mut watches = REGISTRY_WATCHES.lock();
            let Some(position) = watches.iter().position(|watch| watch.subscription == subscription) else { continue };
            watches.remove(position)
        };
        watch.delivery.deliver(STATUS_SUCCESS as u32, 0, &[]);
        unsubscribe(subscription);
    }
}

fn unsubscribe(subscription: u64) {
    let frame = frame_key(registry_wire::UNSUBSCRIBE, subscription);
    let _ = transact(&frame);
}

