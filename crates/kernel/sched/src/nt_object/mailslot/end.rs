//! One handle object's view of a mailslot: its reading end, created with
//! the mailslot, or one writer opened by name.
//!
//! A writer keeps the mailslot's named object, so the name outlives the
//! reading end while writers remain. Closing the reading end's last handle
//! retires its held reads with `STATUS_HANDLES_CLOSED`; closing a writer
//! removes it from the sharing check.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use super::super::pipe::{IoIssuer, Issued, PipeOp, PipeResult};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] use super::super::pipe::NtPipeRetirement as Retirement;
use super::super::{IoCancel, NtObject, STATUS_HANDLES_CLOSED};
use super::slot::NtMailslot;
use super::uapi::{FILE_GENERIC_WRITE, STATUS_INVALID_PARAMETER};

/// `FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT`.
const FILE_SYNCHRONOUS_IO: u32 = 0x0000_0030;
/// `FILE_SYNCHRONOUS_IO_ALERT`.
const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x0000_0010;

pub struct NtMailslotReader { slot: Arc<NtMailslot>, options: u32, closed: AtomicBool }

impl NtMailslotReader {
    pub fn new(slot: Arc<NtMailslot>, options: u32) -> Self { Self { slot, options, closed: AtomicBool::new(false) } }
    pub fn slot(&self) -> &Arc<NtMailslot> { &self.slot }
    /// `NtReadFile` of the next message. # C: O(messages + reads)
    pub fn read(&self, capacity: usize, op: PipeOp) -> Issued { self.slot.read(capacity, op) }
    /// `NtCancelIoFile[Ex]` over reads issued through this end. # C: O(reads)
    pub fn cancel(&self, cancel: IoCancel) -> bool {
        self.slot.retire_reads(|op| cancel.matches(op.owner()), super::super::STATUS_CANCELLED)
    }
    fn close_end(&self) {
        if self.closed.swap(true, Ordering::AcqRel) { return; }
        self.slot.retire_reads(|_| true, STATUS_HANDLES_CLOSED);
    }
}

impl IoIssuer for NtMailslotReader {
    fn synchronous(&self) -> bool { self.options & FILE_SYNCHRONOUS_IO != 0 }
    fn alertable(&self) -> bool { self.options & FILE_SYNCHRONOUS_IO_ALERT != 0 }
    fn cancel_op(&self, id: u64) -> bool { self.slot.retire_reads(|op| op.id() == id, super::super::STATUS_CANCELLED) }
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    unsafe fn wait_retired(&self, done: impl FnMut() -> bool, apc: Option<&crate::nt_apc::Queue>, deadline_ns: u64) -> Retirement {
        // SAFETY: forwarded contract; retirement wakes the mailslot wait list after unlock.
        unsafe { super::super::pipe::wait_retired_on(&self.slot.waiters, done, apc, deadline_ns) }
    }
}

pub struct NtMailslotWriter { named: Arc<NtObject>, slot: Arc<NtMailslot>, id: u64, closed: AtomicBool }

impl NtMailslotWriter {
    /// Open a writer on the mailslot `named` carries; `access` is the right
    /// the open asks, `granted` the rights the writer handle holds.
    /// # C: O(1)
    pub fn open(named: &Arc<NtObject>, access: u32, granted: u32, sharing: u32) -> Result<Self, u32> {
        let slot = named.mailslot().ok_or(STATUS_INVALID_PARAMETER)?;
        let id = slot.add_writer(access, granted & FILE_GENERIC_WRITE, sharing)?;
        Ok(Self { named: Arc::clone(named), slot, id, closed: AtomicBool::new(false) })
    }
    pub fn slot(&self) -> &Arc<NtMailslot> { &self.slot }
    /// The mailslot's named object this writer keeps. # C: O(1)
    pub fn named(&self) -> &Arc<NtObject> { &self.named }
    /// `NtWriteFile`: one message, complete at once. # C: O(bytes + reads)
    pub fn write(&self, data: Vec<u8>) -> PipeResult { self.slot.write(data) }
    fn close_end(&self) {
        if self.closed.swap(true, Ordering::AcqRel) { return; }
        self.slot.remove_writer(self.id);
    }
}

impl Drop for NtMailslotWriter {
    fn drop(&mut self) { self.close_end(); }
}

/// The mailslot payload of one handle object.
pub enum NtMailslotEnd { Reader(NtMailslotReader), Writer(NtMailslotWriter) }

impl NtMailslotEnd {
    pub fn slot(&self) -> &Arc<NtMailslot> { match self { Self::Reader(reader) => reader.slot(), Self::Writer(writer) => writer.slot() } }
    pub fn reader(&self) -> Option<&NtMailslotReader> { match self { Self::Reader(reader) => Some(reader), Self::Writer(_) => None } }
    pub fn writer(&self) -> Option<&NtMailslotWriter> { match self { Self::Writer(writer) => Some(writer), Self::Reader(_) => None } }
    /// Close this end once: the handle table calls it when the last handle
    /// to the end's object closes. # C: O(reads)
    pub fn close_end(&self) { match self { Self::Reader(reader) => reader.close_end(), Self::Writer(writer) => writer.close_end() } }
    /// Cancel reads in `scope`; a writer holds none. # C: O(reads)
    pub fn cancel(&self, scope: IoCancel) -> bool { self.reader().is_some_and(|reader| reader.cancel(scope)) }
}

/// A writer's writes complete before the service returns; it holds nothing
/// to wait for or withdraw.
impl IoIssuer for NtMailslotEnd {
    fn synchronous(&self) -> bool { self.reader().is_none_or(IoIssuer::synchronous) }
    fn alertable(&self) -> bool { self.reader().is_some_and(IoIssuer::alertable) }
    fn cancel_op(&self, id: u64) -> bool { self.reader().is_some_and(|reader| reader.cancel_op(id)) }
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    unsafe fn wait_retired(&self, done: impl FnMut() -> bool, apc: Option<&crate::nt_apc::Queue>, deadline_ns: u64) -> Retirement {
        match self.reader() {
            // SAFETY: forwarded contract.
            Some(reader) => unsafe { reader.wait_retired(done, apc, deadline_ns) },
            None => Retirement::Retired,
        }
    }
}
