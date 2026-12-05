//! Decisions of a process's registry notification stream (`31ac§1`),
//! ungated so they are testable hosted. The registry service pushes each
//! fired subscription's 8-byte id on a second connection paired with the
//! request connection; the kernel drains it from a work item its readiness
//! wake schedules (`nt_registry/channel.rs`), the same push path for every
//! writer, NT or not.

use alloc::{collections::VecDeque, vec::Vec};
use crate::nt_registry_exchange::{receive_exact, send_all, Stream};
use syscall::registry_wire;

/// Bytes of one pushed record: a little-endian subscription id.
pub(crate) const RECORD_BYTES: usize = 8;
/// Most fired ids kept for watches not yet registered.
pub(crate) const MAX_UNCLAIMED: usize = 64;

/// Attach `stream` as the notification stream `token` pairs: the attach
/// frame, then the service's echo of `token`, which orders the attach
/// before any later subscription. # C: O(1) plus stream waits
pub(crate) fn attach<S: Stream>(stream: &S, token: u64) -> Option<()> {
    let mut frame = [0u8; 4 + 1 + RECORD_BYTES];
    frame[..4].copy_from_slice(&((1 + RECORD_BYTES) as u32).to_le_bytes());
    frame[4] = registry_wire::NOTIFY_ATTACH;
    frame[5..].copy_from_slice(&token.to_le_bytes());
    send_all(stream, &frame)?;
    let mut echo = [0u8; RECORD_BYTES];
    receive_exact(stream, &mut echo)?;
    (u64::from_le_bytes(echo) == token).then_some(())
}

/// Reassembly of records split across reads.
#[derive(Default)]
pub(crate) struct Records { partial: [u8; RECORD_BYTES], have: usize }

impl Records {
    /// Append the ids completed by `bytes`. # C: O(bytes)
    pub(crate) fn feed(&mut self, mut bytes: &[u8], out: &mut Vec<u64>) {
        while !bytes.is_empty() {
            let take = (RECORD_BYTES - self.have).min(bytes.len());
            self.partial[self.have..self.have + take].copy_from_slice(&bytes[..take]);
            self.have += take; bytes = &bytes[take..];
            if self.have == RECORD_BYTES { out.push(u64::from_le_bytes(self.partial)); self.have = 0; }
        }
    }
}

/// Fired ids that arrived before their watch was registered: the service
/// can fire a subscription between its reply and the watch's registration.
/// Bounded: an id whose request was cancelled meanwhile is never claimed.
#[derive(Default)]
pub(crate) struct Unclaimed { ids: VecDeque<u64> }

impl Unclaimed {
    /// Keep `id` for a later `claim`, dropping the oldest past the bound. # C: O(1)
    pub(crate) fn keep(&mut self, id: u64) {
        if self.ids.len() == MAX_UNCLAIMED { self.ids.pop_front(); }
        self.ids.push_back(id);
    }
    /// Whether `id` already fired; it is claimed by this call. # C: O(N)
    pub(crate) fn claim(&mut self, id: u64) -> bool {
        let Some(at) = self.ids.iter().position(|kept| *kept == id) else { return false };
        self.ids.remove(at); true
    }
}

#[cfg(test)]
#[path = "tests/nt_registry_notify.rs"]
mod tests;
