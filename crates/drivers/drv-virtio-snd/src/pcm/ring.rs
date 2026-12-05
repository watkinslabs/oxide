//! Period-message accounting over one stream's DMA ring. The application
//! fills the ring (copy or mmap); while the stream runs every whole period
//! between the last message sent and the application pointer becomes one
//! device message, and every completed message advances the hardware
//! position by one period. Positions are byte counts since PREPARE.

/// Bytes of the per-message area in the transfer scratch frame: the
/// `virtio_snd_pcm_xfer` header first, the `virtio_snd_pcm_status` at
/// `SND_XFER_STATUS_OFF`.
pub(crate) const MSG_BYTES: u64 = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ring {
    pub period: u32,
    pub periods: u32,
    /// Bytes the application has made available.
    pub appl: u64,
    /// Bytes handed to the device as messages.
    pub queued: u64,
    /// Bytes the device has completed.
    pub hw: u64,
}

impl Ring {
    /// A ring of `buffer` bytes in whole `period`s, inside `capacity` bytes of
    /// DMA area and `max_msgs` message slots. # C: O(1)
    pub(crate) fn new(period: u32, buffer: u32, capacity: u32, max_msgs: u32) -> Option<Self> {
        if period == 0 || buffer == 0 || buffer > capacity || buffer % period != 0 { return None; }
        let periods = buffer / period;
        (periods <= max_msgs).then_some(Self { period, periods, appl: 0, queued: 0, hw: 0 })
    }

    /// # C: O(1)
    pub(crate) fn bytes(&self) -> u64 { u64::from(self.period) * u64::from(self.periods) }

    /// Back to the empty ring PREPARE leaves. # C: O(1)
    pub(crate) fn reset(&mut self) { self.appl = 0; self.queued = 0; self.hw = 0; }

    /// Room the application may still fill. # C: O(1)
    pub(crate) fn free(&self) -> u64 { self.bytes().saturating_sub(self.appl.saturating_sub(self.hw)) }

    /// Where the next `len` application bytes land: ring offset and how many
    /// fit before the wrap and inside the free room. # C: O(1)
    pub(crate) fn write_span(&self, len: usize) -> (u64, usize) {
        let off = self.appl % self.bytes();
        let to_wrap = self.bytes() - off;
        (off, (len as u64).min(to_wrap).min(self.free()) as usize)
    }

    /// The application filled `n` more bytes. # C: O(1)
    pub(crate) fn wrote(&mut self, n: usize) { self.appl += n as u64; }

    /// The application pointer, as the core reports it for an mmap ring,
    /// never ahead of one full ring past the hardware. # C: O(1)
    pub(crate) fn set_appl(&mut self, appl: u64) { self.appl = appl.min(self.hw + self.bytes()).max(self.queued); }

    /// The slot of the next message to send, if a whole period is ready and
    /// a slot is free. # C: O(1)
    pub(crate) fn next_message(&self) -> Option<u32> {
        let period = u64::from(self.period);
        if self.queued + period > self.appl || self.queued - self.hw >= self.bytes() { return None; }
        Some(((self.queued / period) % u64::from(self.periods)) as u32)
    }

    /// # C: O(1)
    pub(crate) fn sent(&mut self) { self.queued += u64::from(self.period); }

    /// One message completed; false if none was outstanding. # C: O(1)
    pub(crate) fn completed(&mut self) -> bool {
        if self.hw >= self.queued { return false; }
        self.hw += u64::from(self.period);
        true
    }

    /// Byte offset of the hardware position inside the ring. # C: O(1)
    pub(crate) fn hw_offset(&self) -> u64 { self.hw % self.bytes() }

    /// # C: O(1)
    pub(crate) fn in_flight(&self) -> u64 { (self.queued - self.hw) / u64::from(self.period) }
}

#[cfg(test)]
#[path = "tests/ring.rs"]
mod tests;
