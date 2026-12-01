//! Requests and polling threads that can still use one submitter's resources.
use alloc::{collections::BTreeMap, sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use sync::{Spinlock, TaskList};
use sched::task_work::TaskWork;
use super::jobs::{Irq, Job, Queue};
use sched::live::WaitList;
use crate::io_uring_abi::submit_work::Pending;
use syscall::errno::Errno;

use crate::io_uring::{cancel::cancel_one, req::IoReq, sqpoll::SqData};

#[derive(Default)]
struct State {
    pending: Pending<IoReq>,
    pollers: Vec<Weak<SqData>>,
    workers: BTreeMap<u32, Arc<sched::Task>>,
    ready: Queue,
    local: BTreeMap<usize, (Weak<crate::io_uring::ctx::IoUringInode>, usize)>,
    token: Option<TaskWork>,
    provisioned: bool,
}

pub struct Submitter {
    task: Weak<sched::Task>,
    sq: Option<(Weak<SqData>, Arc<WaitList>)>,
    state: Spinlock<State, TaskList>,
    generation: AtomicU64,
    wait: WaitList,
}

impl Submitter {
    /// Allocate a task-owned submission context. # C: O(1)
    pub fn new(task: &Arc<sched::Task>, sq: Option<&Arc<SqData>>) -> Arc<Self> {
        Arc::new(Self { task: Arc::downgrade(task), sq: sq.map(|sq| (Arc::downgrade(sq), sq.wake_source())), state: Spinlock::new(State::default()), generation: AtomicU64::new(0), wait: WaitList::new() })
    }

    /// Provision the coalesced notification and reserve a payload slot. # C: O(1) amortized
    pub(super) fn reserve(&self) -> Result<(), Errno> {
        let mut state = self.state.lock_irqsave::<Irq>();
        if !state.provisioned {
            state.token = Some(TaskWork::try_new().ok_or(Errno::Enomem)?);
            state.provisioned = true;
        }
        state.ready.reserve()
    }

    /// A deferred ring stays discoverable for exit even if the original
    /// request completed while its command callback was still retained.
    /// # C: O(log rings)
    pub(super) fn attach_local(&self, ring: &Arc<crate::io_uring::ctx::IoUringInode>) {
        let mut state = self.state.lock_irqsave::<Irq>();
        state.local.entry(Arc::as_ptr(ring) as usize).or_insert_with(|| (Arc::downgrade(ring), 0)).1 += 1;
    }

    pub(super) fn detach_local(&self, ring: &crate::io_uring::ctx::IoUringInode) {
        let mut state = self.state.lock_irqsave::<Irq>();
        let key = ring as *const _ as usize;
        let count = &mut state.local.get_mut(&key).expect("admitted deferred ring").1;
        *count -= 1;
        if *count == 0 { state.local.remove(&key); }
    }

    pub(super) fn release_slot(&self) { self.state.lock_irqsave::<Irq>().ready.release(); }

    /// Enqueue a retained payload and notify its real submitter. # C: O(waiters)
    pub(super) fn enqueue(self: &Arc<Self>, job: Job) {
        let token = {
            let mut state = self.state.lock_irqsave::<Irq>();
            state.ready.push(job);
            state.token.take()
        };
        if let Some(token) = token {
            // A live payload retains its drain receipt. Exit drains all such
            // receipts while this task still admits notifications.
            let task = self.task.upgrade().expect("live io_uring submitter");
            assert!(sched::task_work::add(&task, token, self.clone()).is_ok(),
                "task-work closed with io_uring receipts outstanding");
            if sched::preempt::in_atomic() || sched::preempt::irqs_disabled() {
                sched::live::zombies::reclaim::defer_release(task);
            }
            if let Some((_, wake)) = &self.sq { wake.wake_all(); }
        }
    }

    /// Begin a request or poller execution-context lifetime. # C: O(1)
    pub fn acquire(&self) -> Result<(), Errno> { self.state.lock_irqsave::<super::jobs::Irq>().pending.acquire() }

    /// Last reference has released the borrowed MM and file table. # C: O(waiters)
    pub fn release(&self) {
        self.state.lock_irqsave::<super::jobs::Irq>().pending.release();
        self.changed();
    }

    /// Determine the callback state from the current executor and ring lifetime. # C: O(1)
    pub(in crate::io_uring) fn terminating_callback(&self, task: &sched::Task, ring: &crate::io_uring::ctx::IoUringInode) -> bool {
        let sq_stopping = self.sq.as_ref().map(|(weak, _)| weak.upgrade().is_none_or(|sq| sq.stopping()));
        crate::io_uring_abi::submit_work::terminating_callback(task.exiting.load(Ordering::Acquire),
            task.kernel_thread.load(Ordering::Acquire), sq_stopping, ring.test_state(crate::io_uring::ctx::state::DYING))
    }

    /// Old-image submissions cease once exit/exec closes the context. # C: O(1)
    pub fn closed(&self) -> bool { self.state.lock_irqsave::<super::jobs::Irq>().pending.closed() }

    /// Rouse a drainer when running work can be cancelled or has finished. # C: O(waiters)
    pub fn changed(&self) {
        if self.closed() {
            self.generation.fetch_add(1, Ordering::Release);
            self.wait.wake_all();
        }
    }

    /// Keep each live request reachable until its completion. # C: O(log requests)
    pub fn enroll(&self, req: &Arc<IoReq>) -> Result<(), Errno> { self.state.lock_irqsave::<super::jobs::Irq>().pending.enroll(req) }

    /// Release the task's request reference outside its state lock. # C: O(log requests + waiters)
    pub fn forget(&self, req: &IoReq) {
        let released = self.state.lock_irqsave::<super::jobs::Irq>().pending.remove(req);
        drop(released);
        self.changed();
    }

    /// Track a polling thread that borrows this task's execution context. # C: O(pollers)
    pub fn add_poller(&self, poller: &Arc<SqData>) -> Result<(), Errno> {
        let mut state = self.state.lock_irqsave::<super::jobs::Irq>();
        if state.pending.closed() { return Err(Errno::Ecanceled); }
        state.pollers.retain(|weak| weak.strong_count() != 0);
        state.pollers.try_reserve(1).map_err(|_| Errno::Enomem)?;
        state.pollers.push(Arc::downgrade(poller));
        Ok(())
    }

    /// Track an issuing worker through its final borrowed-context access.
    /// # C: O(log tasks)
    pub fn enter_worker(&self) -> Option<Working<'_>> {
        let task = sched::registry::lookup(sched::live::current()?.tid)?;
        let tid = task.tid;
        let mut state = self.state.lock_irqsave::<super::jobs::Irq>();
        if state.pending.closed() { return None; }
        assert!(state.workers.insert(tid, task).is_none());
        Some(Working(self, tid))
    }

    fn drain(&self, task: &sched::Task) {
        let (pollers, workers) = {
            let mut state = self.state.lock_irqsave::<super::jobs::Irq>();
            state.pending.close();
            let workers: Vec<_> = state.workers.values().map(|worker| {
                worker.set_worker_notify();
                worker.clone()
            }).collect();
            (core::mem::take(&mut state.pollers), workers)
        };
        for worker in workers { sched::live::signal_wake_up(&worker); }
        for poller in pollers.into_iter().filter_map(|weak| weak.upgrade()) {
            poller.stop_for_exit();
        }
        loop {
            let generation = self.generation.load(Ordering::Acquire);
            sched::task_work::run(task);
            let (requests, local) = {
                let state = self.state.lock_irqsave::<super::jobs::Irq>();
                if state.pending.drained() { return; }
                let local: Vec<_> = state.local.values().filter_map(|(ring, _)| ring.upgrade()).collect();
                (state.pending.outstanding(), local)
            };
            for ring in local { super::jobs::run_local(&ring); }
            for req in requests {
                let _ = cancel_one(&req);
            }
            // SAFETY: exit/exec owns this retired task context. No spinlock or
            // MM teardown lock is held while waiting for request completion.
            unsafe { sched::live::wait_event_uninterruptible(&self.wait,
                || self.generation.load(Ordering::Acquire) != generation); }
        }
    }
}

impl sched::task_work::Callback for Submitter {
    fn run(self: Arc<Self>, _task: &sched::Task, token: TaskWork) {
        // The one consumer keeps the notification until the queue is empty.
        // A producer racing the last pop either joins this run or takes the
        // token after publication and schedules the next.
        loop {
            let job = {
                let mut state = self.state.lock_irqsave::<Irq>();
                match state.ready.pop() {
                    Some(job) => job,
                    None => { state.token = Some(token); return; }
                }
            };
            job.run();
        }
    }
}

pub struct Working<'a>(&'a Submitter, u32);

impl Drop for Working<'_> {
    fn drop(&mut self) {
        let task = {
            let mut state = self.0.state.lock_irqsave::<super::jobs::Irq>();
            let task = state.workers.remove(&self.1).expect("registered io worker");
            task.clear_worker_notify();
            task
        };
        drop(task);
    }
}

/// Close admission before releasing this task's address space and files.
/// # C: O(outstanding requests and pollers) per cancellation pass
pub fn cancel_task(task: &sched::Task) {
    if let Some(work) = task.existing_io_uring_work::<Submitter>() {
        // Keep the closed context in the slot while callbacks run on this
        // task. A callback cannot open a second scope for the retiring image.
        work.drain(task);
        drop(task.take_io_uring_work::<Submitter>());
    }
}
