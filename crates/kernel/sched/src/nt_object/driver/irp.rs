//! One I/O request packet: queued → handed out → answered → finished,
//! finished exactly once (`31gi§4`).
//!
//! The manager lock is held for every transition except the waiter's
//! reads; the IRP's own lock nests inside it. A finish returns the
//! caller's completion, which runs after every lock is released.

use alloc::{boxed::Box, sync::{Arc, Weak}, vec::Vec};
use sync::{NtDeviceIo, Spinlock};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;
use crate::Task;
use super::super::{IoOwner, NtObject};
use super::uapi::IrpCall;
use super::NtDeviceManager;

/// Final outcome reported to the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IrpResult { pub status: u32, pub information: u64, pub data: Vec<u8> }

/// Run once, outside every driver lock, with the final result.
pub type IrpCompletion = Box<dyn FnOnce(IrpResult) + Send>;

/// Thread that issued an IRP. The IRP holds a reference to it until the
/// IRP is freed, so the host can open it by id while dispatching even after
/// it exited and was reaped (`nt_cid::lookup_thread`).
#[derive(Clone)]
pub struct Requester(Arc<Task>);

impl Requester {
    /// Requester `task`. # C: O(1)
    pub fn new(task: Arc<Task>) -> Self { crate::nt_cid::assign_thread(&task); Self(task) }
    /// The requesting thread. # C: O(1)
    pub fn thread(&self) -> &Arc<Task> { &self.0 }
}

struct State {
    /// Device file the IRP belongs to; `None` once finished or for FREE/CANCEL.
    file: Option<Arc<NtObject>>,
    input: Option<Vec<u8>>,
    answered: bool,
    pending: bool,
    canceled: bool,
    user_ptr: u64,
    result: Option<IrpResult>,
    completion: Option<IrpCompletion>,
}

/// One request packet.
pub struct NtIrp {
    call: IrpCall,
    manager: Weak<NtDeviceManager>,
    requester: Option<Requester>,
    owner: Option<IoOwner>,
    in_size: u32,
    out_size: u32,
    st: Spinlock<State, NtDeviceIo>,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    done: WaitList,
}

impl NtIrp {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(call: IrpCall, manager: Weak<NtDeviceManager>, file: Option<Arc<NtObject>>, requester: Option<Requester>,
                      owner: Option<IoOwner>, input: Vec<u8>, out_size: u32, completion: Option<IrpCompletion>) -> Arc<Self> {
        Arc::new(Self { call, manager, requester, owner, in_size: input.len() as u32, out_size,
            st: Spinlock::new(State { file, input: Some(input), answered: false, pending: false, canceled: false,
                user_ptr: 0, result: None, completion }),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            done: WaitList::new() })
    }

    /// What the IRP asks the host to do. # C: O(1)
    pub fn call(&self) -> IrpCall { self.call }
    /// Caller's output capacity. # C: O(1)
    pub fn out_size(&self) -> u32 { self.out_size }
    /// Bytes of input handed to the host with the IRP. # C: O(1)
    pub fn in_size(&self) -> u32 { self.in_size }
    pub(super) fn requester(&self) -> Option<&Requester> { self.requester.as_ref() }
    pub(super) fn owner(&self) -> Option<IoOwner> { self.owner }
    pub(super) fn manager(&self) -> Option<Arc<NtDeviceManager>> { self.manager.upgrade() }
    pub(super) fn file(&self) -> Option<Arc<NtObject>> { self.st.lock().file.clone() }
    pub(super) fn take_input(&self) -> Vec<u8> { self.st.lock().input.take().unwrap_or_default() }
    pub(super) fn user_ptr(&self) -> u64 { self.st.lock().user_ptr }
    pub(super) fn is_canceled(&self) -> bool { self.st.lock().canceled }

    /// Mark canceled; true when the mark is new. # C: O(1)
    pub(super) fn mark_canceled(&self) -> bool {
        let mut st = self.st.lock();
        !core::mem::replace(&mut st.canceled, true)
    }

    /// Record the host's answer to the dispatch. # C: O(1)
    pub(super) fn answer(&self, user_ptr: u64, pending: bool) {
        {
            let mut st = self.st.lock();
            st.user_ptr = user_ptr;
            st.answered = true;
            st.pending |= pending;
        }
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.done.wake_all();
    }

    /// Finish with `status`; `data` is cut to the caller's output size.
    /// Returns the completion to run once locks are released; `None` when
    /// already finished. # C: O(data)
    pub(super) fn finish(&self, status: u32, data: &[u8], information: u64) -> Option<(IrpCompletion, IrpResult)> {
        let taken = {
            let mut st = self.st.lock();
            st.file.take()?;
            let size = (self.out_size as usize).min(data.len());
            let result = IrpResult { status, information, data: if self.call.awaited() { data[..size].to_vec() } else { Vec::new() } };
            st.result = Some(result.clone());
            st.input = None;
            st.completion.take().map(|completion| (completion, result))
        };
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.done.wake_all();
        taken
    }

    /// Final result, once finished. # C: O(data)
    pub fn result(&self) -> Option<IrpResult> { self.st.lock().result.clone() }
    /// Whether the IRP finished. # C: O(1)
    pub fn is_finished(&self) -> bool { self.st.lock().result.is_some() }
    /// Whether the host answered the dispatch with pending. # C: O(1)
    pub fn is_pending(&self) -> bool { let st = self.st.lock(); st.answered && st.pending }

    /// Whether the issuing service returns `STATUS_PENDING` for this IRP: an
    /// overlapped request the driver marked pending does, even if it has
    /// finished since, and its completion is reported as a later one.
    /// # C: O(1)
    pub fn reports_pending(&self, synchronous: bool) -> bool { !synchronous && self.is_pending() }

    /// Block until `ready` holds for this IRP; only a fatal signal (the
    /// thread terminating) interrupts, as the object server's wait for an
    /// I/O request is interrupted by nothing else. False when interrupted.
    /// # Sleeps: yes # C: O(N_wakeups)
    /// # Safety: process context, no driver lock held.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_killable(&self, ready: impl Fn(&Self) -> bool) -> bool {
        // SAFETY: caller is process context holding no driver lock; the
        // predicate takes and drops the IRP lock itself.
        let outcome = unsafe { crate::live::wait_event_killable(&self.done, || ready(self)) };
        matches!(outcome, crate::WaitOutcome::Ready)
    }
}
