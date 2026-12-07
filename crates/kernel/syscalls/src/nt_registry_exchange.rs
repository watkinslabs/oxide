//! Target-independent request/reply exchange over one process's registry
//! endpoint.  The kernel boundary supplies the socket; this module owns the
//! framing, the settlement of what an interrupted exchange still owes the
//! stream, and the rule that a stream whose framing was lost is never reused.

use alloc::vec::Vec;
use sched::nt_object::{ExchangeDebt, RegistryExchange};
use syscall::registry_wire;

/// Why one stream operation moved no bytes.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Fault {
    /// A fatal signal ended the wait ([`REPLY_WAIT`]); the stream is intact.
    Interrupted,
    /// The stream failed; its framing cannot be trusted again.
    Broken,
}

/// Byte transport of one connected registry stream.
pub trait Stream {
    /// Write some of `bytes`. # C: O(bytes)
    fn send(&self, bytes: &[u8]) -> Result<usize, Fault>;
    /// Read some bytes; `Ok(0)` at end of stream. # C: O(bytes) or O(wait)
    fn receive(&self, bytes: &mut [u8]) -> Result<usize, Fault>;
}

/// Signal mask of each reply read: the endpoint's call wait.
pub const REPLY_WAIT: sched::WaitState = sched::nt_object::REGISTRY_CALL_WAIT;

/// Bytes discarded per read while draining an abandoned reply.
const DRAIN_CHUNK: usize = 256;
/// Length prefix of every frame.
const PREFIX: usize = 4;

/// Send one length-prefixed request and read its whole reply while holding
/// the endpoint's gate.  A signal that interrupts the exchange leaves its
/// unsent request tail and its reply owed on the endpoint; the next exchange
/// sends and drains them first, as an in-kernel RPC client drains an
/// abandoned reply.  Only a stream error tears the endpoint.
/// # C: O(owed + frame + reply) plus stream waits
pub fn exchange<E, S: Stream>(held: &RegistryExchange<'_, E>, stream: &S, frame: &[u8]) -> Option<Vec<u8>> {
    if held.is_torn() || frame.len() > registry_wire::MAX_FRAME { return None; }
    let mut debt = held.take_debt();
    let result = settle(stream, &mut debt).and_then(|()| exchange_frames(stream, frame, &mut debt));
    match result {
        Ok(reply) => Some(reply),
        Err(Fault::Interrupted) => { held.owe(debt); None }
        Err(Fault::Broken) => { held.tear(); None }
    }
}

/// Send what an earlier request left unsent, then discard each owed reply.
/// Progress is recorded in `debt` as it is made. # C: O(owed bytes)
fn settle<S: Stream>(stream: &S, debt: &mut ExchangeDebt) -> Result<(), Fault> {
    while !debt.unsent.is_empty() {
        let count = stream.send(&debt.unsent)?;
        if count == 0 { return Err(Fault::Broken); }
        debt.unsent.drain(..count);
    }
    let mut sink = [0u8; DRAIN_CHUNK];
    while debt.replies != 0 {
        while (debt.header_read as usize) < PREFIX {
            let at = debt.header_read as usize;
            let count = stream.receive(&mut debt.header[at..])?;
            if count == 0 { return Err(Fault::Broken); }
            debt.header_read += count as u8;
            if debt.header_read as usize == PREFIX { debt.body_left = reply_length(debt.header)? as u32; }
        }
        while debt.body_left != 0 {
            let want = (debt.body_left as usize).min(DRAIN_CHUNK);
            let count = stream.receive(&mut sink[..want])?;
            if count == 0 { return Err(Fault::Broken); }
            debt.body_left -= count as u32;
        }
        debt.replies -= 1; debt.header_read = 0; debt.header = [0; PREFIX];
    }
    Ok(())
}

/// One request and its reply. An interruption after the first request byte
/// records the rest of the request and this reply as owed. # C: O(frame + reply)
fn exchange_frames<S: Stream>(stream: &S, frame: &[u8], debt: &mut ExchangeDebt) -> Result<Vec<u8>, Fault> {
    let mut request = Vec::new();
    request.try_reserve_exact(PREFIX + frame.len()).map_err(|_| Fault::Interrupted)?;
    request.extend_from_slice(&(frame.len() as u32).to_le_bytes()); request.extend_from_slice(frame);
    let mut sent = 0;
    while sent < request.len() {
        match stream.send(&request[sent..]) {
            Ok(0) => return Err(Fault::Broken),
            Ok(count) => sent += count,
            // Nothing left yet: the request never existed for the service.
            Err(Fault::Interrupted) if sent == 0 => return Err(Fault::Interrupted),
            Err(Fault::Interrupted) => { debt.unsent = request.split_off(sent); debt.replies = 1; return Err(Fault::Interrupted); }
            Err(fault) => return Err(fault),
        }
    }
    debt.replies = 1;
    while (debt.header_read as usize) < PREFIX {
        let at = debt.header_read as usize;
        let count = stream.receive(&mut debt.header[at..])?;
        if count == 0 { return Err(Fault::Broken); }
        debt.header_read += count as u8;
    }
    let length = reply_length(debt.header)?;
    let mut reply = Vec::new(); reply.try_reserve_exact(length).map_err(|_| Fault::Broken)?; reply.resize(length, 0);
    let mut have = 0;
    while have < length {
        match stream.receive(&mut reply[have..]) {
            Ok(0) => return Err(Fault::Broken),
            Ok(count) => have += count,
            Err(fault) => { debt.body_left = (length - have) as u32; return Err(fault); }
        }
    }
    *debt = ExchangeDebt::default();
    Ok(reply)
}

fn reply_length(header: [u8; PREFIX]) -> Result<usize, Fault> {
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > registry_wire::MAX_FRAME { return Err(Fault::Broken); }
    Ok(length)
}

pub(crate) fn send_all<S: Stream>(stream: &S, mut bytes: &[u8]) -> Option<()> {
    while !bytes.is_empty() { let count = stream.send(bytes).ok()?; if count == 0 { return None; } bytes = &bytes[count..]; }
    Some(())
}

pub(crate) fn receive_exact<S: Stream>(stream: &S, mut bytes: &mut [u8]) -> Option<()> {
    while !bytes.is_empty() { let count = stream.receive(bytes).ok()?; if count == 0 { return None; } bytes = &mut bytes[count..]; }
    Some(())
}

#[cfg(test)]
#[path = "tests/nt_registry_exchange.rs"]
mod tests;
