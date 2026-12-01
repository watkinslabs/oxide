//! Serialize journal publishers; dirty-file writeback owns its own admission.
use core::sync::atomic::Ordering;
use super::Mount;

pub(crate) struct JournalCommit<'a>(&'a Mount);

impl Mount {
    /// Acquire the publisher without an active handle or transaction gate.
    /// This owner never dispatches cache writeback or acquires mapping locks.
    /// # C: O(1), waiting without an active handle or update gate
    pub(crate) fn begin_journal_commit(&self) -> Option<JournalCommit<'_>> {
        let me = super::core::ctx_id();
        if self.commit_owner.load(Ordering::Acquire) == me
            || self.txn_owner.load(Ordering::Acquire) == me
            || self.state.lock().handles.contains_key(&me) { return None; }
        let claim = || self.commit_owner.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire).is_ok();
        if !claim() {
            // SAFETY: publishers hold no active journal handle or update gate; this owner never waits for mapping locks.
            unsafe { sched::live::wait_event_uninterruptible(&self.batch_wait, claim); }
        }
        Some(JournalCommit(self))
    }
}

impl Drop for JournalCommit<'_> {
    fn drop(&mut self) {
        self.0.commit_owner.store(0, Ordering::Release);
        self.0.batch_wait.wake_all();
    }
}
