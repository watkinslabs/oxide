//! Reserved ingress for one outstanding terminal operation or driver callback.
use alloc::sync::Arc;
use syscall::errno::Errno;

use super::submitter::Submitter;
use crate::io_uring::{ctx::IoUringInode, dispatch::OpOutcome, linux_cmd::DriverRef, req::IoReq};

#[cfg(target_arch = "x86_64")]
pub(in crate::io_uring) type Irq = hal_x86_64::X86IrqGate;
#[cfg(target_arch = "aarch64")]
pub(in crate::io_uring) type Irq = hal_aarch64::ArmIrqGate;

pub(in crate::io_uring) enum Job {
    Complete(Arc<IoReq>, OpOutcome),
    CommandDone(DriverRef, OpOutcome),
    Driver(usize, Arc<IoUringInode>),
}

impl Job {
    /// Run on the submitting task's stack, with its old image still installed. # C: callback-dependent
    pub(super) fn run(self) {
        let ring = match &self {
            Self::Complete(req, _) => &req.ring,
            Self::CommandDone(command, _) => &command.req().ring,
            Self::Driver(_, ring) => ring,
        };
        ring.note_taskrun(false);
        match self {
            Self::Complete(req, out) => super::run::complete_in_task(&req, out),
            Self::CommandDone(command, out) => super::run::complete_in_task(command.req(), out),
            Self::Driver(raw, _) => crate::io_uring::linux_cmd::run_task(raw),
        }
    }
}

pub(in crate::io_uring) type Queue = crate::io_uring_abi::submit_work::Ready<Job>;

pub struct Credit { work: Arc<Submitter>, ring: Arc<IoUringInode> }

impl Credit {
    /// Reserve space before issuing a request or passing its command to a driver. # C: O(1) amortized
    pub fn new(work: &Arc<Submitter>, ring: &Arc<IoUringInode>) -> Result<Self, Errno> {
        if local(ring) {
            ring.local_work.lock_irqsave::<Irq>().reserve()?;
            work.attach_local(ring);
        }
        else { work.reserve()?; }
        Ok(Self { work: work.clone(), ring: ring.clone() })
    }

    /// Take independent synchronization references before transferring the
    /// command or request that contains this credit. # C: O(1)
    pub(in crate::io_uring) fn route(&self) -> Route {
        self.ring.note_taskrun(true);
        let local = local(&self.ring).then(|| (self.ring.local_work.clone(), self.ring.cq_wait.clone()));
        Route { work: self.work.clone(), local }
    }
}

/// These objects can outlive the sender's command. A queued local payload
/// retains its ring/FIFO, and a CQ waiter retains the ring until it removes
/// itself. A submitter stays in its task's slot until all receipts drain.
pub(in crate::io_uring) struct Route {
    work: Arc<Submitter>,
    local: Option<(Arc<sync::Spinlock<Queue, sync::TaskList>>, Arc<sched::live::WaitList>)>,
}

impl Route {
    /// Publish a fully owned payload. No sender touches its request, command
    /// or open file after this transfer. # C: O(waiters)
    pub(in crate::io_uring) fn publish(self, job: Job) {
        if let Some((queue, wait)) = self.local {
            queue.lock_irqsave::<Irq>().push(job);
            wait.wake_all();
        } else {
            self.work.enqueue(job);
        }
        self.work.changed();
    }
}

impl Drop for Credit {
    fn drop(&mut self) {
        if local(&self.ring) {
            self.ring.local_work.lock_irqsave::<Irq>().release();
            self.work.detach_local(&self.ring);
        }
        else { self.work.release_slot(); }
    }
}

/// Ring-local task work runs at this issuer's explicit wait or cancellation. # C: O(1)
pub(in crate::io_uring) fn local(ring: &IoUringInode) -> bool {
    ring.flags & crate::io_uring_abi::uapi::IORING_SETUP_DEFER_TASKRUN != 0
}

/// Run the current submitter's explicitly deferred ring work. # C: O(callbacks)
pub(in crate::io_uring) fn run_local(ring: &IoUringInode) {
    if !local(ring) || !sched::live::current().is_some_and(|task| task.tid == ring.submitter_tid()) { return; }
    loop {
        let job = ring.local_work.lock_irqsave::<Irq>().pop();
        let Some(job) = job else { return };
        job.run();
    }
}

/// Drive both current-task and explicitly-entered ring payloads. # C: O(callbacks)
pub(in crate::io_uring) fn run_ready(ring: &IoUringInode) {
    if let Some(task) = sched::live::current() { sched::task_work::run(task); }
    run_local(ring);
}
