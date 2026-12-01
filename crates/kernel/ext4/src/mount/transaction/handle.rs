//! Active operation scopes and detached completion reservations share one pool.
use alloc::sync::Arc;
use core::{marker::PhantomData, ops::Deref};
use crate::mount::{Mount, MountError};
use super::JournalCredits;

pub(super) enum MountRef<'a> { Borrowed(&'a Mount), Owned(Arc<Mount>) }
impl Deref for MountRef<'_> {
    type Target = Mount;
    fn deref(&self) -> &Mount { match self { Self::Borrowed(mount) => mount, Self::Owned(mount) => mount } }
}

/// Active metadata work. Stop after releasing locks needed by another handle.
pub(crate) struct JournalScope<'a> {
    pub(super) mount: MountRef<'a>,
    pub(super) context: u64,
    pub(super) depth: usize,
    pub(super) outer: bool,
    pub(super) batched: bool,
    pub(super) active: bool,
    pub(super) same_context: PhantomData<*mut ()>,
}
impl JournalScope<'_> {
    fn stop(&mut self) {
        if !self.active { return; }
        pmm::kassert!(crate::mount::ctx_id() == self.context, "journal scope changed execution context");
        let retired = self.mount.state.lock().handles.stop(self.context, self.depth);
        self.active = false;
        if retired { self.mount.batch_wait.wake_all(); }
    }
    /// Complete the operation and its immediate durability/checkpoint contract.
    /// # C: O(transaction IO); # Sleeps: yes; no dependent mapping/page locks
    pub(crate) fn finish<R>(self, result: Result<R, MountError>) -> Result<R, MountError> {
        self.finish_inner(result, true)
    }
    /// Complete the operation; retained home-block checkpointing stays deferred.
    /// # C: O(transaction IO); # Sleeps: yes; no dependent mapping/page locks
    pub(crate) fn finish_deferred<R>(self, result: Result<R, MountError>) -> Result<R, MountError> {
        self.finish_inner(result, false)
    }
    fn finish_inner<R>(mut self, result: Result<R, MountError>, checkpoint: bool) -> Result<R, MountError> {
        self.stop();
        if !self.outer { return result; }
        let publication = if self.batched {
            self.mount.request_batch_writeback();
            Ok(())
        } else { self.mount.publish_and_checkpoint(None, checkpoint, false).map(|_| ()) };
        match (result, publication) {
            (Err(original), Err(MountError::JournalAborted)) => Err(original),
            (_, Err(error)) => Err(error),
            (result, Ok(())) => result,
        }
    }
}
impl Drop for JournalScope<'_> {
    fn drop(&mut self) { self.stop(); }
}

/// Capacity owned by completion work; not an active update blocking commit.
pub(crate) struct JournalReservation {
    pub(super) mount: Option<Arc<Mount>>,
    pub(super) credits: JournalCredits,
    pub(super) slots: u32,
}
impl JournalReservation {
    /// Transfer reserved capacity into this execution context without seeking space.
    /// # C: O(log active); # Ctx: process; # Sleeps: only publisher gate
    pub(crate) fn activate(mut self) -> Result<JournalScope<'static>, MountError> {
        let mount = self.mount.as_ref().unwrap().clone();
        let admitted = mount.activate_journal_reservation(self.credits, self.slots)?;
        let owner = self.mount.take().unwrap();
        Ok(JournalScope { mount: MountRef::Owned(owner), context: crate::mount::ctx_id(),
            outer: admitted.0, depth: admitted.1, batched: admitted.2,
            active: true, same_context: PhantomData })
    }
}
impl Drop for JournalReservation {
    fn drop(&mut self) {
        if let Some(mount) = self.mount.take() {
            mount.state.lock().handles.unreserve(self.slots);
            mount.batch_wait.wake_all();
        }
    }
}
