//! Admission and release of one task's deferred submissions.
use alloc::{collections::{BTreeMap, VecDeque}, sync::Arc, vec::Vec};
use syscall::errno::Errno;

pub(crate) struct Pending<R> {
    closed: bool,
    owners: usize,
    requests: BTreeMap<usize, Arc<R>>,
}

impl<R> Default for Pending<R> {
    fn default() -> Self { Self { closed: false, owners: 0, requests: BTreeMap::new() } }
}

impl<R> Pending<R> {
    pub(crate) fn acquire(&mut self) -> Result<(), Errno> {
        if self.closed { return Err(Errno::Ecanceled); }
        self.owners += 1;
        Ok(())
    }

    pub(crate) fn release(&mut self) { self.owners -= 1; }
    pub(crate) fn close(&mut self) { self.closed = true; }
    pub(crate) fn closed(&self) -> bool { self.closed }
    pub(crate) fn drained(&self) -> bool { self.requests.is_empty() && self.owners == 0 }

    pub(crate) fn enroll(&mut self, req: &Arc<R>) -> Result<(), Errno> {
        if self.closed { return Err(Errno::Ecanceled); }
        // Only a fresh request is enrolled, before it is published elsewhere.
        match self.requests.entry(Arc::as_ptr(req) as usize) {
            alloc::collections::btree_map::Entry::Vacant(slot) => { slot.insert(req.clone()); Ok(()) }
            alloc::collections::btree_map::Entry::Occupied(_) => Err(Errno::Ebusy),
        }
    }

    pub(crate) fn remove(&mut self, req: &R) -> Option<Arc<R>> {
        self.requests.remove(&(req as *const _ as usize))
    }

    pub(crate) fn outstanding(&self) -> Vec<Arc<R>> { self.requests.values().cloned().collect() }
}

/// A live SQ poller executes in the submitter role. Once it stops, its
/// outstanding callbacks run in teardown. Exec still runs old-image work on
/// a live user task. # C: O(1)
pub(crate) fn terminating_callback(exiting: bool, kernel_thread: bool,
    sq_stopping: Option<bool>, ring_dying: bool) -> bool {
    exiting || ring_dying || sq_stopping.unwrap_or(kernel_thread)
}

/// A producer reserves its FIFO slot before its request is made visible.
pub(crate) struct Ready<R> { items: VecDeque<R>, credits: usize }

impl<R> Default for Ready<R> {
    fn default() -> Self { Self { items: VecDeque::new(), credits: 0 } }
}

impl<R> Ready<R> {
    /// Provide capacity for all outstanding producers. # C: O(1) amortized
    pub(crate) fn reserve(&mut self) -> Result<(), Errno> {
        self.items.try_reserve(self.credits + 1).map_err(|_| Errno::Enomem)?;
        self.credits += 1;
        Ok(())
    }

    pub(crate) fn push(&mut self, value: R) {
        self.credits -= 1;
        self.items.push_back(value);
    }
    pub(crate) fn pop(&mut self) -> Option<R> {
        let value = self.items.pop_front()?;
        self.credits += 1;
        Some(value)
    }
    pub(crate) fn release(&mut self) { self.credits -= 1; }
    pub(crate) fn pending(&self) -> bool { !self.items.is_empty() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retiring_one_submitter_waits_for_borrow_release_and_preserves_its_peer() {
        let mut exiting = Pending::default();
        let mut peer = Pending::default();
        let ring = Arc::new(1u8);
        let first = Arc::new(ring.clone());
        let second = Arc::new(ring);
        exiting.acquire().unwrap();
        peer.acquire().unwrap();
        exiting.enroll(&first).unwrap();
        peer.enroll(&second).unwrap();

        exiting.close();
        assert_eq!(exiting.enroll(&second), Err(Errno::Ecanceled));
        assert_eq!(exiting.acquire(), Err(Errno::Ecanceled));
        assert!(Arc::ptr_eq(&exiting.outstanding()[0], &first));
        // The driver has issued a task callback. Terminal completion can
        // remove the request before that callback leaves its borrowed context.
        let callback = first.clone();
        drop(exiting.remove(&first));
        assert!(!exiting.drained());
        assert!(Arc::ptr_eq(&callback, &first));
        drop(callback);
        exiting.release();
        assert!(exiting.drained());
        assert!(Arc::ptr_eq(&peer.outstanding()[0], &second));
        peer.enroll(&first).unwrap();
        assert!(!peer.drained());
    }

    #[test]
    fn ready_payloads_preserve_fifo_and_requeue_without_allocation() {
        let mut ready = Ready::default();
        ready.reserve().unwrap();
        ready.reserve().unwrap();
        let admitted = ready.items.capacity();
        ready.push(10);
        ready.push(20);
        assert_eq!(ready.pop(), Some(10));
        ready.push(30);
        assert_eq!(ready.pop(), Some(20));
        ready.release();
        assert_eq!(ready.pop(), Some(30));
        ready.release();
        assert!(!ready.pending());
        assert_eq!(ready.credits, 0);
        assert_eq!(ready.items.capacity(), admitted);
    }

    #[test]
    fn retiring_exec_admission_preserves_live_old_image_callback_context() {
        let mut old = Pending::<()>::default();
        old.close();
        assert!(old.closed());
        assert!(!terminating_callback(false, false, None, false));
        assert!(!terminating_callback(false, true, Some(false), false));
        assert!(terminating_callback(true, false, None, false));
        assert!(terminating_callback(false, false, None, true));
        assert!(terminating_callback(false, true, Some(true), false));
        assert!(terminating_callback(false, true, None, false));
    }
}
