//! Raw records on a thread's input queue: how one is queued as `WM_INPUT`,
//! what a retrieval of it leaves for the raw-data query, and the buffered read
//! that takes every queued record at once.

use alloc::vec::Vec;
use super::record::{RawRecord, RAWINPUT_ALIGN, WM_INPUT};
use super::super::{queue_status, MessageQueue, QueueError, WinMessage, WindowError, WindowId, WindowManager};
use super::RAWINPUTHEADER_BYTES;

/// What one buffered read took off the queue.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RawBatch {
    /// The packed `RAWINPUT` records, each starting on the record boundary.
    pub bytes: Vec<u8>,
    pub count: u32,
    /// `*pcbSize` afterwards: the size of the record that did not fit, the
    /// size of one record after a read that took some, or zero.
    pub next_size: u32,
    /// The caller's buffer cannot hold even the record that did not fit.
    pub too_small: bool,
    /// Tick count of the last record taken.
    pub time: Option<u32>,
}

/// # C: O(1)
const fn align(size: usize) -> usize { (size + RAWINPUT_ALIGN - 1) & !(RAWINPUT_ALIGN - 1) }

impl MessageQueue {
    /// A retrieval of a raw message leaves its record for the raw-data query,
    /// which answers for nothing else. # C: O(1)
    pub(in super::super) fn note_raw_retrieved(&mut self, message: WinMessage, raw: Option<RawRecord>) {
        if message.message != WM_INPUT { return; }
        if let Some(record) = raw { self.raw_current = Some((message.lparam as u64, record)); }
    }

    /// Queue one raw record as `WM_INPUT` on this queue; its handle is the
    /// next nonzero one. # C: O(1)
    fn post_raw(&mut self, hwnd: WindowId, record: RawRecord, time: u32, pos: (i32, i32)) -> Result<(), QueueError> {
        self.raw_handle = self.raw_handle.checked_add(1).unwrap_or(1);
        let message = WinMessage { hwnd: Some(hwnd), message: WM_INPUT, wparam: record.wparam, lparam: self.raw_handle as i64 };
        self.post_with_bits_at(message, queue_status::QS_RAWINPUT, time, pos)?;
        if let Some(entry) = self.messages.back_mut() { entry.raw = Some(record); }
        Ok(())
    }

    /// The record the raw-data query names by `handle`. # C: O(1)
    pub fn raw_record(&self, handle: u64) -> Option<RawRecord> {
        self.raw_current.filter(|(current, _)| *current == handle && handle != 0).map(|(_, record)| record)
    }

    /// Size of the first queued raw record, which a buffered read with no
    /// buffer reports. # C: O(N_queued)
    pub fn first_raw_size(&self) -> u32 {
        self.messages.iter().find_map(|entry| entry.raw.filter(|_| entry.message.message == WM_INPUT))
            .map_or(0, |record| record.size() as u32)
    }

    /// Take queued raw records in order into a buffer of `capacity` bytes. A
    /// record that does not fit stops the read and is left queued; a read that
    /// drains every record clears the raw wake bit. # C: O(N_queued)
    pub fn take_raw(&mut self, capacity: usize) -> RawBatch {
        let limit = capacity & !(RAWINPUT_ALIGN - 1);
        let mut batch = RawBatch::default();
        let mut next = 0usize;
        let mut index = 0;
        while index < self.messages.len() {
            let entry = &self.messages[index];
            let Some(record) = entry.raw.filter(|_| entry.message.message == WM_INPUT) else { index += 1; continue; };
            if batch.bytes.len() + record.size() > limit { next = record.size(); break; }
            batch.bytes.extend_from_slice(&record.encode()[..record.size()]);
            batch.bytes.resize(align(batch.bytes.len()), 0);
            batch.time = Some(entry.time);
            batch.count += 1;
            self.messages.remove(index);
        }
        if let Some(time) = batch.time { self.note_message_time(time); }
        if next == 0 {
            self.clear_changed(queue_status::QS_RAWINPUT);
            batch.next_size = if batch.count != 0 { super::record::RAWINPUT_BYTES as u32 } else { 0 };
        } else {
            batch.next_size = next as u32;
            batch.too_small = capacity <= next;
        }
        batch
    }
}

impl WindowManager {
    /// Queue one raw record for this process. A registration naming a window
    /// delivers to that window's thread; one naming none delivers to the
    /// focus window. # C: O(N_windows + N_queues)
    pub fn queue_raw_input(&mut self, target: Option<WindowId>, record: RawRecord) -> Result<(), WindowError> {
        let window = target.or(self.focus).ok_or(WindowError::NoFocus)?;
        let owner = self.get(window).ok_or(WindowError::NoSuchWindow)?.owner_tid;
        let pos = self.cursor;
        let time = super::super::msg_time::tick_ms();
        let queue = &mut self.queues.iter_mut().find(|(tid, _)| *tid == owner).ok_or(WindowError::NoSuchWindow)?.1;
        queue.post_raw(window, record, time, pos).map_err(|_| WindowError::QueueFull)
    }

    /// Queue one raw mouse record for this process when its registrations
    /// admit it. Answers whether one was queued. # C: O(N_windows + N_queues)
    pub fn deliver_raw_mouse(&mut self, mouse: super::record::RawMouse, foreground: bool) -> bool {
        let Some((target, wparam)) = self.raw_input.admit_mouse(foreground) else { return false; };
        self.queue_raw_input(target, RawRecord::mouse(mouse, wparam)).is_ok()
    }

    /// # C: O(N_queues)
    fn queue_of(&mut self, tid: u64) -> Option<&mut MessageQueue> {
        self.queues.iter_mut().find(|(owner, _)| *owner == tid).map(|(_, queue)| queue)
    }

    /// The raw record one thread last retrieved under `handle`. # C: O(N_queues)
    pub fn raw_record_for_thread(&mut self, tid: u64, handle: u64) -> Option<RawRecord> {
        self.queue_of(tid)?.raw_record(handle)
    }

    /// Size the thread's first queued raw record reports. # C: O(N_queues + N_queued)
    pub fn first_raw_size_for_thread(&mut self, tid: u64) -> u32 {
        self.queue_of(tid).map_or(0, |queue| queue.first_raw_size())
    }

    /// The buffered read of one thread's raw records. # C: O(N_queues + N_queued)
    pub fn take_raw_for_thread(&mut self, tid: u64, capacity: usize) -> RawBatch {
        match self.queue_of(tid) { Some(queue) => queue.take_raw(capacity), None => RawBatch::default() }
    }
}

/// Bytes the raw-data query writes for `command`: the header alone or the
/// whole record. # C: O(1)
pub const fn raw_data_size(record: &RawRecord, header_only: bool) -> usize {
    if header_only { RAWINPUTHEADER_BYTES } else { record.size() }
}

/// Hand one raw mouse record to every process of the desktop its
/// registrations admit. The foreground process is the one flagged so; with
/// none flagged, the process that holds the window the input arrived on
/// stands in for it. Answers the positions of the processes that took one.
/// # C: O(N_processes * (N_windows + N_queues))
pub fn dispatch_mouse<'a>(processes: impl Iterator<Item = (&'a mut WindowManager, bool)>, holder: usize, mouse: super::record::RawMouse) -> Vec<usize> {
    let processes: Vec<(&'a mut WindowManager, bool)> = processes.collect();
    let foreground = processes.iter().position(|(_, flagged)| *flagged).unwrap_or(holder);
    let mut delivered = Vec::new();
    for (index, (state, _)) in processes.into_iter().enumerate() {
        if state.deliver_raw_mouse(mouse, index == foreground) { delivered.push(index); }
    }
    delivered
}

#[cfg(test)]
#[path = "../tests/rawinput_delivery.rs"]
mod tests;
