//! NT select: the one owner of every native wait. A single-object wait, a
//! multi-object wait, signal-and-wait, a message wait and an internal lock
//! all name their objects here; one dispatcher step tests and satisfies
//! them, and one park sleeps until one of them signals.
//!
//! Order of a wait pass, as the reference select checks it: objects first
//! (a wait-any answers the lowest signaled index), then a queued user APC on
//! an alertable wait, then the deadline. A Linux signal never ends the wait
//! as a result: it is reported as `Interrupted` for the caller to restart.

use alloc::{sync::Arc, vec::Vec};

use super::{dispatcher, NtMutant, NtObject};

/// Which objects satisfy the wait.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SelectOp {
    /// The lowest signaled index satisfies it (`WaitAny`).
    Any,
    /// Every object at once (`WaitAll`).
    All,
}

/// The satisfied index (0 for a wait-all) and whether an acquired mutant's
/// previous owner terminated holding it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Satisfied { pub index: usize, pub abandoned: bool }

/// How one select ended.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SelectOutcome { Satisfied(Satisfied), Alerted, UserApc, TimedOut, Interrupted }

/// Whether a wait can name `object`: it carries a sync the select tests.
/// Every other object is `STATUS_OBJECT_TYPE_MISMATCH` to a wait. # C: O(1)
pub fn waitable(object: &NtObject) -> bool {
    object.event.is_some() || object.semaphore.is_some() || object.mutant.is_some() || object.timer.is_some()
        || object.completion.is_some() || object.keyed_event.is_some() || object.termination().is_some()
}

/// One wait over its objects, for the thread `tid`.
pub struct Select {
    objects: Vec<Arc<NtObject>>,
    op: SelectOp,
    tid: u64,
    /// Pulse epoch captured at wait start, per event slot.
    pulses: Vec<Option<u64>>,
}

impl Select {
    /// Begin a wait: each event slot captures its pulse epoch now, so a pulse
    /// after this point counts as the signal it consumes. # C: O(N)
    pub fn new(objects: Vec<Arc<NtObject>>, op: SelectOp, tid: u64) -> Self {
        let pulses = objects.iter().map(|object| object.event.as_ref().map(|event| event.pulse_epoch())).collect();
        Self { objects, op, tid, pulses }
    }

    /// The waited objects, in slot order. # C: O(1)
    pub fn objects(&self) -> &[Arc<NtObject>] { &self.objects }

    /// Whether a pass at `now_ns` would satisfy the wait; consumes nothing. # C: O(N)
    pub fn ready(&self, now_ns: u64) -> bool {
        let _g = dispatcher::lock();
        let mut slots = (0..self.objects.len()).map(|index| self.slot_ready_locked(index, now_ns));
        match self.op { SelectOp::Any => slots.any(|ready| ready), SelectOp::All => slots.all(|ready| ready) }
    }

    fn slot_ready_locked(&self, index: usize, now_ns: u64) -> bool {
        let object = &self.objects[index];
        let pulsed = object.event.as_ref().zip(self.pulses[index]).is_some_and(|(event, epoch)| event.pulse_pending_locked(epoch));
        pulsed || object.is_signaled_locked(self.tid, now_ns)
    }

    /// Satisfy slot `index` under the held lock: claim a pending pulse, or
    /// consume the object's signal. A mutant newly owned is returned for
    /// indexing after the lock drops. # C: O(1)
    fn satisfy_locked(&mut self, index: usize, now_ns: u64, fresh: &mut Vec<Arc<NtMutant>>) -> bool {
        let object = &self.objects[index];
        if let (Some(event), Some(epoch)) = (object.event.as_ref(), self.pulses[index].as_mut()) {
            if event.try_pulse_since_locked(epoch) { return true; }
        }
        if let Some(mutant) = object.mutant.as_ref() {
            return match mutant.try_acquire_locked(self.tid) {
                Some(true) => { fresh.push(Arc::clone(mutant)); true }
                Some(false) => true,
                None => false,
            };
        }
        object.try_wait_at_locked(self.tid, now_ns)
    }

    /// Test and satisfy in one dispatcher step: a wait-any takes the lowest
    /// ready slot, a wait-all every slot or none. # C: O(N)
    pub fn try_satisfy(&mut self, now_ns: u64) -> Option<Satisfied> {
        let mut fresh: Vec<Arc<NtMutant>> = Vec::new();
        let index = {
            let _g = dispatcher::lock();
            match self.op {
                SelectOp::Any => (0..self.objects.len()).find(|&index|
                    self.slot_ready_locked(index, now_ns) && self.satisfy_locked(index, now_ns, &mut fresh)),
                SelectOp::All => {
                    if !(0..self.objects.len()).all(|index| self.slot_ready_locked(index, now_ns)) { None }
                    else { for index in 0..self.objects.len() { self.satisfy_locked(index, now_ns, &mut fresh); } Some(0) }
                }
            }
        };
        for mutant in fresh { mutant.index_acquired(self.tid); }
        let index = index?;
        let abandoned = match self.op {
            SelectOp::Any => took_abandoned(&self.objects[index], self.tid),
            SelectOp::All => self.objects.iter().fold(false, |any, object| took_abandoned(object, self.tid) | any),
        };
        Some(Satisfied { index, abandoned })
    }

    /// Earliest armed expiry among the waited timers. # C: O(N)
    pub fn timer_deadline(&self) -> Option<u64> { self.objects.iter().filter_map(|object| object.timer_deadline()).min() }

    /// Register `list` on every waited object, so a signal from any process
    /// wakes this wait. # C: O(N)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn watch(&self, list: &Arc<crate::live::WaitList>) -> Vec<super::WaitBlock> {
        self.objects.iter().filter_map(|object| super::watch_object(object, list)).collect()
    }

    /// Wait until the objects satisfy the select, a user APC is queued to an
    /// alertable waiter (`apc`), `deadline_ns` passes (0: never) or a Linux
    /// signal is pending. Parks on `list`, which every object's signal wakes.
    /// # Sleeps: yes
    /// # SAFETY: process context on the waiting task, holding no lock a
    /// signaller takes; `list` and the objects outlive the call.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait(&mut self, list: &Arc<crate::live::WaitList>, deadline_ns: u64, now: impl Fn() -> u64,
                       apc: Option<&crate::nt_apc::Queue>) -> SelectOutcome {
        // SAFETY: forwarded contract.
        unsafe { self.wait_slots(list, deadline_ns, now, apc, None) }
    }

    /// A dispatcher wait, objects with no message queue: it parks on a wait
    /// list of its own, which only its objects' signals wake (with a queued
    /// APC or a Linux signal, which wake the thread itself). Another object
    /// of the same process signalling, or a message queued for one of its
    /// threads, never wakes it. # Sleeps: yes
    /// # SAFETY: as [`Self::wait`].
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_dispatcher(&mut self, deadline_ns: u64, now: impl Fn() -> u64,
                                  apc: Option<&crate::nt_apc::Queue>) -> SelectOutcome {
        let list = Arc::new(crate::live::WaitList::new());
        // SAFETY: forwarded contract; the list lives for the whole wait.
        unsafe { self.wait(&list, deadline_ns, now, apc) }
    }

    /// [`Self::wait`] with one more slot after the objects (`slot`, a
    /// message queue). A wait-any tests it after every object and answers it
    /// as index `objects().len()`; a wait-all also requires it, without
    /// consuming it, and answers index 0. Its own expiry joins the park
    /// deadline. # Sleeps: yes
    /// # SAFETY: as [`Self::wait`]; `list` is also the list the slot's
    /// producer wakes.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_with(&mut self, list: &Arc<crate::live::WaitList>, deadline_ns: u64, now: impl Fn() -> u64,
                            apc: Option<&crate::nt_apc::Queue>, slot: &mut dyn WaitSlot) -> SelectOutcome {
        // SAFETY: forwarded contract.
        unsafe { self.wait_slots(list, deadline_ns, now, apc, Some(slot)) }
    }

    /// One pass: satisfy the objects, then the slot. A wait-all holding a
    /// slot is satisfied only while the slot is ready too. # C: O(N)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    fn pass(&mut self, at: u64, slot: &mut Option<&mut dyn WaitSlot>) -> Option<Satisfied> {
        let slot_ready = |slot: &mut Option<&mut dyn WaitSlot>| slot.as_mut().is_some_and(|slot| slot.ready(at));
        match self.op {
            SelectOp::All if slot.is_some() => if slot_ready(slot) { self.try_satisfy(at) } else { None },
            SelectOp::All => self.try_satisfy(at),
            SelectOp::Any => self.try_satisfy(at).or_else(|| slot_ready(slot).then_some(Satisfied { index: self.objects.len(), abandoned: false })),
        }
    }

    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    unsafe fn wait_slots(&mut self, list: &Arc<crate::live::WaitList>, deadline_ns: u64, now: impl Fn() -> u64,
                         apc: Option<&crate::nt_apc::Queue>, mut slot: Option<&mut dyn WaitSlot>) -> SelectOutcome {
        let _watches = self.watch(list);
        loop {
            let at = now();
            if let Some(satisfied) = self.pass(at, &mut slot) { return SelectOutcome::Satisfied(satisfied); }
            if let Some(queue) = apc.filter(|queue| queue.wait_pending(at)) {
                return if queue.take_wait_alert() { SelectOutcome::Alerted } else { SelectOutcome::UserApc };
            }
            if deadline_ns != 0 && at >= deadline_ns { return SelectOutcome::TimedOut; }
            let objects = earliest(earliest(deadline_ns, self.timer_deadline()), slot.as_mut().and_then(|slot| slot.deadline()));
            let park = earliest(objects, apc.and_then(|queue| queue.next_timer_due()));
            let (this, op) = (&*self, self.op);
            // SAFETY: forwarded contract; the predicate only reads the objects,
            // the slot and the APC queue, none of which a waker holds locked.
            let outcome = unsafe { crate::live::wait_event::wait_nt(list, crate::WaitState::Interruptible, apc.is_some(), park, &now, || {
                let at = now();
                let slot_ready = slot.as_mut().is_some_and(|slot| slot.ready(at));
                let objects = match (op, slot.is_some()) { (SelectOp::All, true) => slot_ready && this.ready(at), (SelectOp::All, false) => this.ready(at), (SelectOp::Any, _) => this.ready(at) || slot_ready };
                objects || apc.is_some_and(|queue| queue.wait_pending(at))
            }) };
            if outcome == crate::WaitOutcome::Interrupted {
                return match self.pass(now(), &mut slot) { Some(satisfied) => SelectOutcome::Satisfied(satisfied), None => SelectOutcome::Interrupted };
            }
        }
    }
}

/// One wait slot after a select's objects, such as a thread's message
/// queue: readiness the select tests last, and its own next expiry.
pub trait WaitSlot {
    /// Whether the slot satisfies the wait at `now_ns`. # C: slot
    fn ready(&mut self, now_ns: u64) -> bool;
    /// The slot's next expiry, as of its last `ready`. # C: O(1)
    fn deadline(&mut self) -> Option<u64>;
}

/// Acquire `mutant`, a kernel-held mutant object, for thread `tid`: a
/// dispatcher select with no deadline and no APC; false when a Linux signal
/// ended it. # Sleeps: yes
/// # SAFETY: as [`Select::wait`].
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub unsafe fn acquire(mutant: &Arc<NtObject>, tid: u64) -> bool {
    let mut select = Select::new(alloc::vec![Arc::clone(mutant)], SelectOp::Any, tid);
    // SAFETY: forwarded contract.
    matches!(unsafe { select.wait_dispatcher(0, timekeeper::monotonic_ns, None) }, SelectOutcome::Satisfied(_))
}

/// Earliest of a wait deadline (0: none) and an optional expiry. # C: O(1)
pub fn earliest(deadline_ns: u64, expiry: Option<u64>) -> u64 {
    match (deadline_ns, expiry) {
        (0, Some(at)) => at,
        (deadline, Some(at)) => deadline.min(at),
        (deadline, None) => deadline,
    }
}

/// Consume a mutant's abandoned grant for the thread whose wait just
/// acquired `object`; false for every other kind. # C: O(1)
fn took_abandoned(object: &NtObject, tid: u64) -> bool {
    object.mutant.as_ref().is_some_and(|mutant| mutant.take_abandoned_grant(tid))
}

#[cfg(test)]
#[path = "select/tests.rs"]
mod tests;
