//! The named pipe shared by its server instances.
//!
//! It holds the creation parameters, the instance count that keeps the name
//! published, the instances waiting for a client in arrival order, and the
//! threads blocked in `FSCTL_PIPE_WAIT`.

use alloc::{collections::VecDeque, sync::{Arc, Weak}};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] use crate::live::WaitList;
use sync::{Spinlock, TaskList as TaskListClass};

use super::config::NtPipeConfig;
use super::instance::NtPipeInstance;
use super::uapi::{STATUS_ACCESS_DENIED, STATUS_PIPE_NOT_AVAILABLE, GENERIC_READ, GENERIC_WRITE,
    FILE_READ_DATA, FILE_WRITE_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE};

struct Shared { instances: u32, listeners: VecDeque<Weak<NtPipeInstance>> }

pub struct NtPipe {
    config: NtPipeConfig,
    /// The pipe's descriptor, which every instance and end answers.
    security: crate::nt_object::SecurityCell,
    shared: Spinlock<Shared, TaskListClass>,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] pub(super) waiters: WaitList,
}

/// Outcome of `FSCTL_PIPE_WAIT`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtPipeWait { Ready, Interrupted, TimedOut }

impl NtPipe {
    pub fn new(config: NtPipeConfig) -> Self {
        Self { config, security: crate::nt_object::SecurityCell::new(), shared: Spinlock::new(Shared { instances: 0, listeners: VecDeque::new() }),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] waiters: WaitList::new() }
    }

    pub fn config(&self) -> NtPipeConfig { self.config }
    /// The pipe's descriptor cell. # C: O(1)
    pub fn security(&self) -> &crate::nt_object::SecurityCell { &self.security }
    pub fn instances(&self) -> u32 { self.shared.lock().instances }

    /// Admit one more server instance, under the pipe's own limit when
    /// `limited` (the creating instance is never limited). Callers
    /// serialise this with name publication. # C: O(1)
    pub(in super::super) fn reserve_instance(&self, limited: bool) -> bool {
        let mut shared = self.shared.lock();
        if limited && shared.instances >= self.config.max_instances { return false; }
        shared.instances += 1;
        true
    }

    /// Drop one instance; returns the instances that remain. # C: O(1)
    pub(in super::super) fn release_instance(&self) -> u32 {
        let mut shared = self.shared.lock();
        shared.instances = shared.instances.saturating_sub(1);
        shared.instances
    }

    /// Start a reserved instance; it listens from creation. # C: O(1)
    pub fn start_instance(self: &Arc<Self>) -> Arc<NtPipeInstance> {
        let instance = Arc::new(NtPipeInstance::new(Arc::clone(self)));
        self.add_listener(&instance);
        instance
    }

    pub(super) fn add_listener(&self, instance: &Arc<NtPipeInstance>) {
        self.shared.lock().listeners.push_back(Arc::downgrade(instance));
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] self.waiters.wake_all();
    }

    /// Whether some instance is waiting for a client. # C: O(listeners)
    pub fn has_listener(&self) -> bool {
        self.shared.lock().listeners.iter().any(|weak| weak.upgrade().is_some_and(|instance| instance.is_listening()))
    }

    /// Attach a client to the oldest listening instance. The access the
    /// client requests must be allowed by the pipe's sharing.
    /// # C: O(listeners)
    pub fn connect(&self, access: u32) -> Result<(Arc<NtPipeInstance>, u64), u32> {
        loop {
            let next = {
                let mut shared = self.shared.lock();
                let Some(weak) = shared.listeners.front().cloned() else { return Err(STATUS_PIPE_NOT_AVAILABLE); };
                match weak.upgrade() {
                    Some(instance) if instance.is_listening() => instance,
                    _ => { shared.listeners.pop_front(); continue; }
                }
            };
            let reads = access & (GENERIC_READ | FILE_READ_DATA) != 0;
            let writes = access & (GENERIC_WRITE | FILE_WRITE_DATA) != 0;
            if (reads && self.config.sharing & FILE_SHARE_READ == 0) || (writes && self.config.sharing & FILE_SHARE_WRITE == 0) {
                return Err(STATUS_ACCESS_DENIED);
            }
            let accepted = next.accept();
            let mut shared = self.shared.lock();
            if let Some(index) = shared.listeners.iter().position(|weak| weak.as_ptr() == Arc::as_ptr(&next)) {
                shared.listeners.remove(index);
            }
            drop(shared);
            if let Some(generation) = accepted { return Ok((next, generation)); }
        }
    }

    /// Block until an instance listens or `deadline_ns` passes (0: never).
    /// # Sleeps: yes
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_listener(&self, deadline_ns: u64, now: impl Fn() -> u64) -> NtPipeWait {
        // SAFETY: the caller is process context holding no pipe lock; the
        // predicate takes and drops the pipe and instance locks itself.
        let outcome = unsafe { crate::live::wait_event(&self.waiters, crate::WaitState::Killable, deadline_ns, now, || self.has_listener()) };
        match outcome {
            crate::WaitOutcome::Ready => NtPipeWait::Ready,
            crate::WaitOutcome::Interrupted => NtPipeWait::Interrupted,
            crate::WaitOutcome::TimedOut => NtPipeWait::TimedOut,
        }
    }
}
