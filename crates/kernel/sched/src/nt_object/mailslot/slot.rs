//! One mailslot: the messages its writers queued, the reads waiting for one,
//! the writers' sharing, and the information `FileMailslotQueryInformation`
//! reports.
//!
//! A message is read whole: a read whose buffer is smaller than the next
//! message fails with `STATUS_BUFFER_TOO_SMALL` and leaves the message
//! queued. A write is complete once its message is queued. Reads are served
//! in arrival order.

use alloc::{collections::VecDeque, vec::Vec};
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] use crate::live::WaitList;
use sync::{Spinlock, TaskList as TaskListClass};

use super::super::pipe::{Issued, PipeOp, PipeResult, Retired};
use super::uapi::*;

struct Writer { id: u64, access: u32, sharing: u32 }

struct Inner { messages: VecDeque<Vec<u8>>, reads: VecDeque<(PipeOp, usize)>, writers: Vec<Writer> }

pub struct NtMailslot {
    max_message_size: u32,
    /// The creator's timeout: `READ_TIMEOUT_NONE` waits forever, 0 fails a
    /// read at once, a negative value is relative, a positive one absolute,
    /// all in 100 ns units.
    read_timeout: AtomicI64,
    inner: Spinlock<Inner, TaskListClass>,
    next_writer: AtomicU64,
    /// The mailslot's descriptor, which every end answers.
    security: crate::nt_object::SecurityCell,
    /// Woken after every retirement so synchronous readers recheck.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] pub(super) waiters: WaitList,
}

impl NtMailslot {
    pub fn new(max_message_size: u32, read_timeout: i64) -> Self {
        Self { max_message_size, read_timeout: AtomicI64::new(read_timeout),
            inner: Spinlock::new(Inner { messages: VecDeque::new(), reads: VecDeque::new(), writers: Vec::new() }),
            next_writer: AtomicU64::new(1), security: crate::nt_object::SecurityCell::new(),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] waiters: WaitList::new() }
    }

    /// The mailslot's descriptor cell. # C: O(1)
    pub fn security(&self) -> &crate::nt_object::SecurityCell { &self.security }
    pub fn read_timeout(&self) -> i64 { self.read_timeout.load(Ordering::Acquire) }
    /// `FileMailslotSetInformation`. # C: O(1)
    pub fn set_read_timeout(&self, timeout: i64) { self.read_timeout.store(timeout, Ordering::Release); }

    fn finish(&self, retired: Retired) -> Option<PipeResult> {
        let own = retired.run();
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] self.waiters.wake_all();
        own
    }

    /// Read the next message into at most `capacity` bytes. A read that
    /// fails at once (no message under a zero timeout, a message larger than
    /// the buffer) is refused without reporting through the status block.
    /// # C: O(messages + reads)
    pub(super) fn read(&self, capacity: usize, op: PipeOp) -> Issued {
        let mut retired = Retired::new(Some(op.id()));
        let mut inner = self.inner.lock();
        if inner.messages.is_empty() && self.read_timeout() == 0 { return Issued::Failed(STATUS_IO_TIMEOUT); }
        inner.reads.push_back((op, capacity));
        Self::reselect(&mut inner, &mut retired);
        drop(inner);
        match self.finish(retired) {
            Some(result) if result.status & SEVERITY_ERROR == SEVERITY_ERROR => Issued::Failed(result.status),
            Some(result) => Issued::Done(result),
            None => Issued::Pending,
        }
    }

    /// Queue `data` as one message; the write completes at once. # C: O(bytes + reads)
    pub(super) fn write(&self, data: Vec<u8>) -> PipeResult {
        let length = data.len();
        let mut retired = Retired::new(None);
        let mut inner = self.inner.lock();
        inner.messages.push_back(data);
        Self::reselect(&mut inner, &mut retired);
        drop(inner);
        self.finish(retired);
        PipeResult::transferred(STATUS_SUCCESS, length)
    }

    /// Serve held reads in order from the queued messages.
    fn reselect(inner: &mut Inner, retired: &mut Retired) {
        while let Some(size) = inner.messages.front().map(Vec::len) {
            let Some((op, capacity)) = inner.reads.pop_front() else { break; };
            if capacity < size { retired.push(op, PipeResult::status(STATUS_BUFFER_TOO_SMALL)); continue; }
            let data = inner.messages.pop_front().unwrap_or_default();
            retired.push(op, PipeResult { status: STATUS_SUCCESS, information: size, data });
        }
    }

    /// Admit one writer open: the writer must share reading; beside an
    /// existing writer, a writer asking or holding write access needs both
    /// to share writing. `access` is the right the open asks; `granted` the
    /// writer's rights. Returns the writer's identity. # C: O(1)
    pub(super) fn add_writer(&self, access: u32, granted: u32, sharing: u32) -> Result<u64, u32> {
        if sharing & FILE_SHARE_READ == 0 { return Err(STATUS_SHARING_VIOLATION); }
        let mut inner = self.inner.lock();
        if let Some(latest) = inner.writers.last() {
            let writes = access & (GENERIC_WRITE | FILE_WRITE_DATA) != 0 || latest.access & FILE_WRITE_DATA != 0;
            if writes && !(sharing & FILE_SHARE_WRITE != 0 && latest.sharing & FILE_SHARE_WRITE != 0) {
                return Err(STATUS_SHARING_VIOLATION);
            }
        }
        let id = self.next_writer.fetch_add(1, Ordering::Relaxed);
        inner.writers.push(Writer { id, access: granted, sharing });
        Ok(id)
    }

    pub(super) fn remove_writer(&self, id: u64) { self.inner.lock().writers.retain(|writer| writer.id != id); }

    /// Retire held reads `select` picks with `status`. # C: O(reads)
    pub(super) fn retire_reads(&self, select: impl Fn(&PipeOp) -> bool, status: u32) -> bool {
        let mut retired = Retired::new(None);
        let mut inner = self.inner.lock();
        let mut keep = VecDeque::new();
        let mut found = false;
        for (op, capacity) in inner.reads.drain(..) {
            if select(&op) { found = true; retired.push(op, PipeResult::status(status)); } else { keep.push_back((op, capacity)); }
        }
        inner.reads = keep;
        drop(inner);
        self.finish(retired);
        found
    }

    /// Whether `id` is no longer held. # C: O(reads)
    pub fn retired(&self, id: u64) -> bool { !self.inner.lock().reads.iter().any(|(op, _)| op.id() == id) }

    /// `FILE_MAILSLOT_QUERY_INFORMATION`: maximum message size, quota (0),
    /// next message size (`MAILSLOT_NO_MESSAGE` when empty), messages
    /// queued, read timeout. # C: O(1)
    pub fn query(&self) -> [u8; QUERY_INFORMATION_SIZE] {
        let inner = self.inner.lock();
        let next = inner.messages.front().map_or(MAILSLOT_NO_MESSAGE, |message| message.len().min(u32::MAX as usize) as u32);
        let count = inner.messages.len().min(u32::MAX as usize) as u32;
        drop(inner);
        let mut out = [0u8; QUERY_INFORMATION_SIZE];
        out[0..4].copy_from_slice(&self.max_message_size.to_le_bytes());
        out[8..12].copy_from_slice(&next.to_le_bytes());
        out[12..16].copy_from_slice(&count.to_le_bytes());
        out[16..24].copy_from_slice(&self.read_timeout().to_le_bytes());
        out
    }
}
