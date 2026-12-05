//! Last-handle close of a completion port abandons its blocked removers.

use super::*;
use crate::nt_object::NtHandleTable;

/// Closing one of two handles leaves removers waiting; closing the last
/// wakes them as abandoned, and the wait reports it without blocking.
#[test]
fn closing_the_last_port_handle_abandons_its_removers() {
    let table = NtHandleTable::new();
    let object = table.new_completion_port(0);
    let port = object.completion().unwrap();
    let first = table.insert(object.clone(), 0).unwrap();
    let second = table.insert(object, 0).unwrap();
    let epoch = port.epoch();
    assert!(table.close(first));
    assert!(!port.abandoned_since(epoch), "another handle keeps the port open");
    assert!(table.close(second));
    assert!(port.abandoned_since(epoch), "last close must abandon the waiter");
    // SAFETY: hosted process context; the predicate is already true.
    assert_eq!(unsafe { port.wait(epoch, 0, || 0) }, PortWait::Abandoned);
}

/// A remover that starts after the close is not abandoned by it.
#[test]
fn a_later_remover_is_not_abandoned_by_an_earlier_close() {
    let port = NtCompletionPort::new(0);
    port.last_handle_closed();
    let epoch = port.epoch();
    assert!(!port.abandoned_since(epoch));
    port.post(NtCompletionPacket { key: 1, overlapped: 2, status: 0, information: 3 });
    // SAFETY: hosted process context; a packet is queued.
    assert_eq!(unsafe { port.wait(epoch, 0, || 0) }, PortWait::Ready);
}


/// An APC queued to an alertable remover ends its wait; a queued packet
/// outranks an APC already pending.
#[test]
fn an_apc_ends_an_alertable_remove_but_not_a_ready_one() {
    let port = NtCompletionPort::new(0);
    let epoch = port.epoch();
    let mut checks = 0;
    let clock = core::cell::Cell::new(0u64);
    let now = || { clock.set(clock.get() + 1); clock.get() };
    // The APC arrives after the remover went to sleep.
    // SAFETY: hosted process context; the deadline bounds the loop.
    let outcome = unsafe { port.wait_alertable(epoch, 1_000, now, || { checks += 1; checks > 1 }) };
    assert_eq!(outcome, PortWait::UserApc);
    port.post(NtCompletionPacket { key: 1, overlapped: 2, status: 0, information: 3 });
    // SAFETY: as above; a packet is queued.
    assert_eq!(unsafe { port.wait_alertable(epoch, 0, || 0, || true) }, PortWait::Ready);
}
