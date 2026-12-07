//! Completion-port removers: hand-off to the latest remover, last-handle
//! abandonment, APC ordering.

use super::*;
use crate::nt_object::NtHandleTable;

const PACKET: NtCompletionPacket = NtCompletionPacket { key: 1, overlapped: 2, status: 0, information: 3 };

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
    let remover = port.begin_remove().unwrap_err();
    assert!(table.close(first));
    assert!(!port.abandoned_since(epoch), "another handle keeps the port open");
    assert!(table.close(second));
    assert!(port.abandoned_since(epoch), "last close must abandon the waiter");
    // SAFETY: hosted process context; the predicate is already true.
    assert_eq!(unsafe { port.wait(&remover, epoch, 0, || 0, None) }, PortWait::Abandoned);
}

/// The last handle's close satisfies a wait on the port itself, through
/// the object's own readiness; a removal that empties the queue ends it.
#[test]
fn closing_the_last_port_handle_signals_the_port() {
    let table = NtHandleTable::new();
    let object = table.new_completion_port(0);
    let port = object.completion().unwrap();
    let handle = table.insert(object.clone(), 0).unwrap();
    assert!(!object.is_signaled());
    assert!(table.close(handle));
    assert!(object.is_signaled(), "a thread waiting on the closed port is released");
    port.post(PACKET);
    assert_eq!(port.try_remove(), Some(PACKET));
    assert!(!object.is_signaled(), "the removal that empties the queue resets the signal");
}

/// A packet posted while a remover waits is handed to it: a thread that
/// calls remove afterwards finds nothing to steal, and the woken remover
/// owns the packet.
#[test]
fn a_post_hands_the_packet_to_the_waiting_remover() {
    let port = NtCompletionPort::new(0);
    let epoch = port.epoch();
    let remover = port.begin_remove().unwrap_err();
    port.post(PACKET);
    assert_eq!(port.try_remove(), None, "a later remover must not steal the handed packet");
    assert!(!port.is_signaled(), "a handed packet does not signal the port");
    // SAFETY: hosted process context; the remover already holds its packet.
    assert_eq!(unsafe { port.wait(&remover, epoch, 0, || 0, None) }, PortWait::Ready(PACKET));
}

/// Removers are served last in, first out.
#[test]
fn the_latest_remover_is_served_first() {
    let port = NtCompletionPort::new(0);
    let older = port.begin_remove().unwrap_err();
    let newer = port.begin_remove().unwrap_err();
    port.post(PACKET);
    assert_eq!(port.end_remove(&older), None);
    assert_eq!(port.end_remove(&newer), Some(PACKET));
}

/// A remover withdrawing (timeout) after a post handed it a packet still
/// returns the packet.
#[test]
fn a_withdrawal_racing_a_post_keeps_the_packet() {
    let port = NtCompletionPort::new(0);
    let remover = port.begin_remove().unwrap_err();
    port.post(PACKET);
    assert_eq!(port.end_remove(&remover), Some(PACKET));
    port.post(PACKET);
    assert_eq!(port.depth(), 1, "after withdrawal posts queue again");
}

/// An APC queued to an alertable remover ends its wait.
#[test]
fn an_apc_ends_an_alertable_remove() {
    let port = NtCompletionPort::new(0);
    let epoch = port.epoch();
    let queue = crate::nt_apc::Queue::new();
    let _ = queue.push(crate::nt_apc::Apc { routine: 1, argument1: 0, argument2: 0, argument3: 0, flags: 0 });
    let remover = port.begin_remove().unwrap_err();
    // SAFETY: hosted process context; the APC is already queued.
    assert_eq!(unsafe { port.wait(&remover, epoch, 0, || 1, Some(&queue)) }, PortWait::UserApc);
    port.post(PACKET);
    assert_eq!(port.depth(), 1, "a withdrawn remover takes no packet");
}
