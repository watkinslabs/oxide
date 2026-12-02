//! Target-independent request/reply exchange over one shared registry
//! endpoint.  The kernel boundary supplies the socket; this module owns the
//! framing and the rule that a stream whose framing was lost is never reused.

use alloc::vec::Vec;
use sched::nt_object::NtRegistryEndpoint;
use syscall::registry_wire;

/// Byte transport of one connected registry stream.
pub trait Stream {
    /// Write some of `bytes`; `None` on error. # C: O(bytes)
    fn send(&self, bytes: &[u8]) -> Option<usize>;
    /// Read some bytes; `Some(0)` at end of stream, `None` on error. # C: O(bytes) or O(wait)
    fn receive(&self, bytes: &mut [u8]) -> Option<usize>;
}

/// Send one length-prefixed request and read its whole reply.
/// The caller holds `endpoint.exchange()` for the call.  A failure after the
/// first request byte left the stream tears the endpoint: the next sharer would
/// otherwise read this request's late reply as its own.
/// # C: O(frame + reply) plus stream waits
pub fn exchange<E, S: Stream>(endpoint: &NtRegistryEndpoint<E>, stream: &S, frame: &[u8]) -> Option<Vec<u8>> {
    if endpoint.is_torn() || frame.len() > registry_wire::MAX_FRAME { return None; }
    let reply = exchange_frames(stream, frame);
    if reply.is_none() { endpoint.tear(); }
    reply
}

fn exchange_frames<S: Stream>(stream: &S, frame: &[u8]) -> Option<Vec<u8>> {
    let frame_len = (frame.len() as u32).to_le_bytes();
    send_all(stream, &frame_len)?; send_all(stream, frame)?;
    let mut length = [0u8; 4]; receive_exact(stream, &mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > registry_wire::MAX_FRAME { return None; }
    let mut reply = Vec::new(); reply.try_reserve_exact(length).ok()?; reply.resize(length, 0);
    receive_exact(stream, &mut reply)?;
    Some(reply)
}

fn send_all<S: Stream>(stream: &S, mut bytes: &[u8]) -> Option<()> {
    while !bytes.is_empty() { let count = stream.send(bytes)?; if count == 0 { return None; } bytes = &bytes[count..]; }
    Some(())
}

fn receive_exact<S: Stream>(stream: &S, mut bytes: &mut [u8]) -> Option<()> {
    while !bytes.is_empty() { let count = stream.receive(bytes)?; if count == 0 { return None; } bytes = &mut bytes[count..]; }
    Some(())
}

#[cfg(test)]
#[path = "tests/nt_registry_exchange.rs"]
mod tests;
