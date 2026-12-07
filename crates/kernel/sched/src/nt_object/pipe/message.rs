//! Messages queued for one pipe end to read.
//!
//! Every write is one message, even on a byte-type pipe; a byte-mode read
//! spans messages while a message-mode read returns at most the head
//! message, reporting `STATUS_BUFFER_OVERFLOW` when part of it remains.

use alloc::{collections::VecDeque, vec::Vec};

use super::io::{PipeOp, PipeResult, Retired};
use super::uapi::{STATUS_BUFFER_OVERFLOW, STATUS_SUCCESS};

pub(super) struct Message {
    pub data: Vec<u8>,
    pub read_pos: usize,
    /// The writer's operation while it is still held.
    pub writer: Option<PipeOp>,
}

impl Message {
    pub fn remaining(&self) -> usize { self.data.len() - self.read_pos }
}

#[derive(Default)]
pub(super) struct MessageQueue { pub messages: VecDeque<Message> }

impl MessageQueue {
    pub fn is_empty(&self) -> bool { self.messages.is_empty() }
    /// Unread bytes across every message. # C: O(messages)
    pub fn available(&self) -> usize { self.messages.iter().map(Message::remaining).sum() }

    /// Consume one read of at most `capacity` bytes. Writers of fully read
    /// messages that are still held retire with their whole length.
    /// # C: O(capacity + messages)
    pub fn read(&mut self, capacity: usize, message_read: bool, retired: &mut Retired) -> PipeResult {
        let mut data = Vec::new();
        let mut status = STATUS_SUCCESS;
        if message_read {
            let Some(head) = self.messages.front_mut() else { return PipeResult::transferred(status, 0); };
            let count = capacity.min(head.remaining());
            data.extend_from_slice(&head.data[head.read_pos..head.read_pos + count]);
            head.read_pos += count;
            if head.remaining() != 0 { status = STATUS_BUFFER_OVERFLOW; } else { self.pop_head(retired); }
        } else {
            // The read takes what is available up to its size; it visits the
            // head message at least once, so an empty message at the head is
            // consumed even by a zero-byte read, and stops as soon as its
            // size is reached, leaving an empty message behind it queued.
            let mut available = 0usize;
            for message in &self.messages {
                available += message.remaining();
                if available >= capacity { break; }
            }
            let size = capacity.min(available);
            loop {
                let Some(head) = self.messages.front_mut() else { break; };
                let count = (size - data.len()).min(head.remaining());
                data.extend_from_slice(&head.data[head.read_pos..head.read_pos + count]);
                head.read_pos += count;
                if head.remaining() == 0 { self.pop_head(retired); }
                if data.len() >= size { break; }
            }
        }
        let information = data.len();
        PipeResult { status, information, data }
    }

    fn pop_head(&mut self, retired: &mut Retired) {
        let Some(mut message) = self.messages.pop_front() else { return; };
        if let Some(op) = message.writer.take() {
            retired.push(op, PipeResult::transferred(STATUS_SUCCESS, message.data.len()));
        }
    }

    /// Retire held writers whose message now fits the reader's buffer: the
    /// queued bytes up to and including the message stay within
    /// `buffer_size`, or the message is empty. A nonblocking writer that
    /// does not fit retires with what was read so far and its message is
    /// dropped. # C: O(messages)
    pub fn reselect_writers(&mut self, buffer_size: usize, writer_nonblocking: bool, retired: &mut Retired) {
        let mut avail = 0usize;
        let mut index = 0;
        while index < self.messages.len() {
            let message = &mut self.messages[index];
            avail += message.remaining();
            if message.writer.is_some() {
                if avail <= buffer_size || message.data.is_empty() {
                    let length = message.data.len();
                    if let Some(op) = message.writer.take() { retired.push(op, PipeResult::transferred(STATUS_SUCCESS, length)); }
                } else if writer_nonblocking {
                    avail -= message.remaining();
                    let written = message.read_pos;
                    if let Some(mut dropped) = self.messages.remove(index) {
                        if let Some(op) = dropped.writer.take() { retired.push(op, PipeResult::transferred(STATUS_SUCCESS, written)); }
                    }
                    continue;
                }
            }
            index += 1;
        }
    }

    /// Fail every held writer with `status` and drop its message; drop the
    /// remaining data too when `discard_data`. # C: O(messages)
    pub fn terminate_writers(&mut self, status: u32, discard_data: bool, retired: &mut Retired) {
        let mut kept = VecDeque::new();
        while let Some(mut message) = self.messages.pop_front() {
            if let Some(op) = message.writer.take() { retired.push(op, PipeResult::status(status)); continue; }
            if !discard_data { kept.push_back(message); }
        }
        self.messages = kept;
    }

    /// Retire held writers selected by `select` as cancelled, dropping
    /// their messages. # C: O(messages)
    pub fn cancel_writers(&mut self, mut select: impl FnMut(&PipeOp) -> bool, status: u32, retired: &mut Retired) -> bool {
        let mut cancelled = false;
        let mut index = 0;
        while index < self.messages.len() {
            if self.messages[index].writer.as_ref().is_some_and(&mut select) {
                if let Some(mut message) = self.messages.remove(index) {
                    if let Some(op) = message.writer.take() { retired.push(op, PipeResult::status(status)); }
                }
                cancelled = true;
                continue;
            }
            index += 1;
        }
        cancelled
    }
}
