// A signal interrupting an exchange at any byte of its request or reply
// leaves the stream framed: the same connection then answers the next
// request with that request's own reply.

use super::*;
use core::cell::Cell;

/// Transport over a real socket that moves at most `chunk` bytes per call
/// and reports a signal on the `interrupt_at`-th call of one direction.
struct Signalled<'a> { inner: &'a UnixStream, chunk: usize, on_send: bool, interrupt_at: usize, calls: Cell<usize> }

impl Signalled<'_> {
    fn interrupted(&self, sending: bool) -> bool {
        if sending != self.on_send { return false; }
        let call = self.calls.get(); self.calls.set(call + 1);
        call == self.interrupt_at
    }
}

impl Stream for Signalled<'_> {
    fn send(&self, bytes: &[u8]) -> Result<usize, Fault> {
        if self.interrupted(true) { return Err(Fault::Interrupted); }
        let take = bytes.len().min(self.chunk); self.inner.send(&bytes[..take])
    }
    fn receive(&self, bytes: &mut [u8]) -> Result<usize, Fault> {
        if self.interrupted(false) { return Err(Fault::Interrupted); }
        let take = bytes.len().min(self.chunk); self.inner.receive(&mut bytes[..take])
    }
}

const REQUEST: &[u8] = b"first-request-with-a-long-reply";

fn interrupted_then_answered(chunk: usize, on_send: bool, interrupt_at: usize) {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let service = service(&std::format!("signal-{}", NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let endpoint = launched(&service);
    let held = enter(&endpoint);
    let signalled = Signalled { inner: held.stream(), chunk, on_send, interrupt_at, calls: Cell::new(0) };
    let first = exchange(&held, &signalled, REQUEST);
    drop(held);
    // An interruption fails only its own exchange; one past the last call
    // never fired and the exchange completed.
    assert!(first.is_none() || first.as_deref() == Some(REQUEST), "chunk {chunk} send {on_send} at {interrupt_at}");
    assert!(!endpoint.is_torn(), "a signal tore the endpoint: chunk {chunk} send {on_send} at {interrupt_at}");
    for round in 0..3u8 {
        let next = [b'n', round];
        assert_eq!(ask(&endpoint, &next).as_deref(), Some(&next[..]), "chunk {chunk} send {on_send} at {interrupt_at} round {round}");
    }
}

#[test]
fn a_signal_during_the_reply_read_leaves_the_connection_usable() {
    for chunk in [1, 3, 4, 64] {
        for at in 0..(4 + REQUEST.len()) / chunk + 2 { interrupted_then_answered(chunk, false, at); }
    }
}

#[test]
fn a_signal_during_the_request_send_leaves_the_connection_usable() {
    for chunk in [1, 3, 64] {
        for at in 0..(4 + REQUEST.len()) / chunk + 2 { interrupted_then_answered(chunk, true, at); }
    }
}

#[test]
fn a_signal_during_settlement_is_settled_by_a_later_exchange() {
    let service = service("resettle");
    let endpoint = launched(&service);
    // Interrupt the first exchange mid-reply, then interrupt the settlement
    // of that reply too; a third exchange settles everything.
    for at in [1usize, 0] {
        let held = enter(&endpoint);
        let signalled = Signalled { inner: held.stream(), chunk: 2, on_send: false, interrupt_at: at, calls: Cell::new(0) };
        assert_eq!(exchange(&held, &signalled, REQUEST), None);
    }
    assert!(!endpoint.is_torn());
    assert_eq!(ask(&endpoint, b"after").as_deref(), Some(&b"after"[..]));
}
