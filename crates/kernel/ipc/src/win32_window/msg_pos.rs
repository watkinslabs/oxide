//! Message position and message extra information: the two per-thread values a
//! retrieval records beside the message time.
//!
//! A queued message carries its screen point (the input event's own for
//! hardware input, the desktop cursor of the moment it was queued for every
//! other message), exactly as it carries its tick count; a retrieval copies
//! that point into the reading thread's record, so the retrieved record's
//! point and the position query answer where the pointer was when the message
//! was generated rather than where it is now. The point is kept whole; only
//! the position query packs it. Extra information is thread state a caller sets and a retrieval
//! resets: every message this owner queues carries none, which is the value a
//! retrieval therefore records.

use super::{MessageQueue, WindowManager};

/// Pack a screen point the way the position query reports it: the x coordinate
/// in the low half and the y coordinate in the high half, each truncated to a
/// signed 16-bit coordinate. # C: O(1)
pub const fn pack_pos(x: i32, y: i32) -> u32 { ((y as u16 as u32) << 16) | x as u16 as u32 }

/// Signed x coordinate of a packed position. # C: O(1)
pub const fn pos_x(packed: u32) -> i32 { (packed as u16) as i16 as i32 }

/// Signed y coordinate of a packed position. # C: O(1)
pub const fn pos_y(packed: u32) -> i32 { ((packed >> 16) as u16) as i16 as i32 }

/// The time and screen point a retrieved message carries.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MessageStamp { pub time: u32, pub pt: (i32, i32) }

impl MessageQueue {
    /// # C: O(1)
    pub(super) fn note_message_pos(&mut self, pos: (i32, i32)) { self.message_pos = pos; }
    /// # C: O(1)
    pub(super) fn last_message_pos(&self) -> (i32, i32) { self.message_pos }
    /// # C: O(1)
    pub(super) fn note_message_extra(&mut self, extra: i64) { self.message_extra = extra; }
    /// # C: O(1)
    pub(super) fn last_message_extra(&self) -> i64 { self.message_extra }
}

impl WindowManager {
    /// Packed position of the message one thread last read. A thread that has
    /// read none, and one with no queue, report the origin. # C: O(N_queues)
    pub fn message_pos(&self, tid: u64) -> u32 {
        let (x, y) = self.message_point(tid);
        pack_pos(x, y)
    }

    /// Screen point of the message one thread last read, unpacked. A thread
    /// that has read none, and one with no queue, report the origin.
    /// # C: O(N_queues)
    pub fn message_point(&self, tid: u64) -> (i32, i32) {
        self.queues.iter().find(|(owner, _)| *owner == tid).map_or((0, 0), |(_, queue)| queue.last_message_pos())
    }

    /// Time and screen point of the message one thread last read: what a
    /// retrieval writes into the caller's record and what a kernel modal
    /// loop offers the message filter. # C: O(N_queues)
    pub fn message_stamp(&self, tid: u64) -> MessageStamp {
        MessageStamp { time: self.message_time(tid), pt: self.message_point(tid) }
    }

    /// Extra information the calling thread last set, which a retrieval resets.
    /// # C: O(N_queues)
    pub fn message_extra(&self, tid: u64) -> i64 {
        self.queues.iter().find(|(owner, _)| *owner == tid).map_or(0, |(_, queue)| queue.last_message_extra())
    }

    /// Replace one thread's extra information and report what it replaced. A
    /// thread with no queue yet gets one, so the value it sets survives until
    /// its first retrieval. # C: O(N_queues)
    pub fn set_message_extra(&mut self, tid: u64, extra: i64) -> i64 {
        if self.queues.iter().all(|(owner, _)| *owner != tid) { self.queues.push((tid, MessageQueue::default())); }
        let Some((_, queue)) = self.queues.iter_mut().find(|(owner, _)| *owner == tid) else { return 0; };
        let previous = queue.last_message_extra();
        queue.note_message_extra(extra);
        previous
    }

    /// Record the position of a retrieval that no queue entry carried.
    /// # C: O(N_queues)
    pub(super) fn note_thread_message_pos(&mut self, tid: u64, pos: (i32, i32)) {
        if let Some((_, queue)) = self.queues.iter_mut().find(|(owner, _)| *owner == tid) {
            queue.note_message_pos(pos);
            queue.note_message_extra(0);
        }
    }

    /// Desktop cursor point every non-input post records. # C: O(1)
    pub(super) fn queue_pos_default(&self) -> (i32, i32) { self.cursor }
}

#[cfg(test)]
#[path = "tests/msg_pos.rs"]
mod tests;
