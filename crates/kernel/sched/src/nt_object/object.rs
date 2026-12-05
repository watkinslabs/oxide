//! Native object identity and payloads; events and semaphores in children.

use alloc::{string::String, sync::Arc};
use sync::{Spinlock, TaskList as TaskListClass};
use crate::{nt_termination::NtCompletion, Task};
use super::{NtActivationContext, NtCompletionPort, NtDeleteOnClose, NtFileShare, NtJob,
    NtMutant, NtPipe, NtPipeEndpoint, NtRegistryKey, NtTimer, NtToken};

/// NT kernel object kinds exposed to the native runtime.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum NtObjectType {
    Process,
    Thread,
    File,
    Directory,
    Section,
    SymbolicLink,
    Event,
    Semaphore,
    Mutant,
    Timer,
    CompletionPort,
    Token,
    Key,
    Job,
    NamedPipe,
    ActivationContext,
    WindowStation,
    Desktop,
    KeyedEvent,
    /// Kernel-owned I/O device; a file open of its name yields a handle to it.
    Device,
    /// Driver-host device manager (`31gi§2`).
    DeviceManager,
    /// IRP handed to a driver host (`31gi§2`).
    IoRequest,
}
/// Stable identity and type of one native object.
pub struct NtObject {
    pub(super) kind: NtObjectType,
    pub(super) id: u64,
    pub(super) handle_refs: core::sync::atomic::AtomicU32,
    pub(super) desktop: Option<Arc<super::NtDesktop>>,
    pub(super) event: Option<Arc<NtEvent>>,
    pub(super) keyed_event: Option<Arc<super::NtKeyedEvent>>,
    pub(super) semaphore: Option<Arc<NtSemaphore>>,
    pub(super) mutant: Option<Arc<NtMutant>>,
    pub(super) timer: Option<Arc<NtTimer>>,
    pub(super) completion: Option<Arc<NtCompletionPort>>,
    pub(super) activation: Option<Arc<NtActivationContext>>,
    pub(super) token: Option<Arc<NtToken>>,
    pub(super) job: Option<Arc<NtJob>>,
    pub(super) pipe: Option<Arc<NtPipe>>,
    pub(super) pipe_endpoint: Option<Arc<NtPipeEndpoint>>,
    pub(super) file: Option<vfs::FileRef>,
    pub(super) file_info: Option<NtFileInfo>,
    pub(super) section: Option<Arc<NtSection>>,
    pub(super) symbolic_link: Option<Arc<NtSymbolicLink>>,
    pub(super) task: Option<Arc<Task>>,
    #[allow(dead_code)]
    pub(super) file_share: Option<Arc<NtFileShare>>,
    #[allow(dead_code)]
    pub(super) delete_on_close: Option<Arc<NtDeleteOnClose>>,
    pub(super) file_completion: Spinlock<FileCompletion, TaskListClass>,
    /// Directory search filter; `None` until the first directory query.
    pub(super) dir_query: Spinlock<DirState, TaskListClass>,
    /// Console-device payload; `None` for every other object.
    pub(super) condrv: Option<super::condrv::ConDrvObject>,
    /// Driver-host payload; `None` for every other object.
    pub(super) driver: Option<super::driver::DriverObject>,
    /// Registry service handle, connection and notification owner.
    pub(super) registry_key: Option<Arc<NtRegistryKey>>,
}
/// Windows file-descriptor metadata retained by the canonical NT file object.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtFileInfo { pub fd_type: u32, pub cacheable: u32, pub options: u32 }
#[path = "object/file_info.rs"]
mod file_info;
#[path = "object/file_completion.rs"]
mod file_completion;
pub(crate) use file_completion::FileCompletion;
pub use file_completion::{CompletionRefusal, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS, FILE_SKIP_SET_EVENT_ON_HANDLE, FILE_SKIP_SET_USER_EVENT_ON_FAST_IO};
#[path = "object/dir_query.rs"]
mod dir_query;
pub(crate) use dir_query::DirState;
pub use dir_query::{DirWatch, DirWatchEnd};
#[path = "object/section.rs"]
mod section;
pub use section::{NtSection, SectionMemory};
#[path = "object/event.rs"]
mod event;
pub use event::NtEvent;
#[path = "object/semaphore.rs"]
mod semaphore;
pub use semaphore::NtSemaphore;

#[cfg(test)]
#[path = "object/tests.rs"]
mod tests;
/// Target text carried by one NT symbolic-link object. # C: O(1)
pub struct NtSymbolicLink { target: String }
impl NtSymbolicLink {
    /// Construct one immutable symbolic-link target. # C: O(1)
    pub fn new(target: String) -> Arc<Self> { Arc::new(Self { target }) }
    /// Return the link target. # C: O(1)
    pub fn target(&self) -> &str { &self.target }
}

impl NtObject {
    fn bare(kind: NtObjectType, id: u64) -> Self {
        Self { kind, id, event: None, semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None }
    }
    /// Create one immutable native object identity. # C: O(1)
    pub fn new(kind: NtObjectType, id: u64) -> Arc<Self> {
        Arc::new(Self::bare(kind, id))
    }
    /// Create one service-backed registry key object. # C: O(1)
    pub fn new_registry_key(id: u64, key: Arc<NtRegistryKey>) -> Arc<Self> {
        let mut object = Self::bare(NtObjectType::Key, id); object.registry_key = Some(key); Arc::new(object)
    }
    /// Create an event-backed native object. # C: O(1)
    pub fn new_event(id: u64, manual_reset: bool, initial_state: bool) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::Event, id,
            event: Some(Arc::new(NtEvent::new(manual_reset, initial_state))), semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Create a counting semaphore object. # C: O(1)
    pub fn new_semaphore(id: u64, initial: i64, maximum: i64) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::Semaphore, id, event: None,
            semaphore: Some(Arc::new(NtSemaphore::new(initial as u32, maximum as u32))), mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Create a keyed-event rendezvous object. # C: O(1)
    pub fn new_keyed_event(id: u64) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::KeyedEvent, id, event: None,
            semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: Some(Arc::new(super::NtKeyedEvent::new())), handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Create a thread-owned NT mutant. # C: O(1)
    pub fn new_mutant(id: u64, owner: Option<u64>) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::Mutant, id, event: None, semaphore: None,
            mutant: Some(NtMutant::new_shared(owner)), timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Create a waitable NT timer object. # C: O(1)
    pub fn new_timer(id: u64, manual_reset: bool) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::Timer, id, event: None, semaphore: None,
            mutant: None, timer: Some(Arc::new(NtTimer::new(manual_reset))), completion: None, activation: None, token: None, file: None,
            section: None, symbolic_link: None, task: None, job: None, pipe: None, pipe_endpoint: None, file_info: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Create a file object retaining the canonical VFS open description. # C: O(1)
    pub fn new_file(id: u64, file: vfs::FileRef) -> Arc<Self> {
        let delete = NtDeleteOnClose::new(file.as_ref(), false);
        let info = NtFileInfo::from_file(file.as_ref(), 0);
        Self::new_file_with_share_and_info(id, file, info, None, delete)
    }
    /// Create a file object retaining its Windows sharing claim. # C: O(1)
    pub fn new_file_with_share(id: u64, file: vfs::FileRef, file_share: Option<Arc<NtFileShare>>, delete_on_close: Option<Arc<NtDeleteOnClose>>) -> Arc<Self> {
        let info = NtFileInfo::from_file(file.as_ref(), 0);
        Self::new_file_with_share_and_info(id, file, info, file_share, delete_on_close)
    }
    /// Create a file object while retaining its complete Windows descriptor metadata. # C: O(1)
    pub fn new_file_with_share_and_info(id: u64, file: vfs::FileRef, info: NtFileInfo,
                                        file_share: Option<Arc<NtFileShare>>, delete_on_close: Option<Arc<NtDeleteOnClose>>) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::File, id, event: None, semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: Some(file), file_info: Some(info), section: None, symbolic_link: None, task: None, file_share, delete_on_close, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Create an anonymous section object. # C: O(1)
    pub fn new_section(id: u64, section: Arc<NtSection>) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::Section, id, event: None, semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: Some(section), symbolic_link: None, task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Create one symbolic-link object identity. # C: O(1)
    pub fn new_symbolic_link(id: u64, target: String) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::SymbolicLink, id, event: None, semaphore: None, mutant: None, timer: None,
            completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: Some(NtSymbolicLink::new(target)),
            task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Create a process object backed by the canonical scheduler task. # C: O(1)
    pub fn new_process(id: u64, task: Arc<Task>) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::Process, id, event: None, semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: Some(task), file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Create a thread object backed by the canonical scheduler task. # C: O(1)
    pub fn new_thread(id: u64, task: Arc<Task>) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::Thread, id, event: None, semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: Some(task), file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    /// Return the object's NT type. # C: O(1)
    pub fn kind(&self) -> NtObjectType { self.kind }
    /// Return the subsystem-owned stable identity. # C: O(1)
    pub fn id(&self) -> u64 { self.id }
    /// Return the registry key payload carried by a key object. # C: O(1)
    pub fn registry_key(&self) -> Option<Arc<NtRegistryKey>> { self.registry_key.clone() }
    /// Return the event primitive carried by an event object. # C: O(1)
    pub fn event(&self) -> Option<Arc<NtEvent>> { self.event.clone() }
    /// Return the semaphore primitive carried by a semaphore object. # C: O(1)
    pub fn semaphore(&self) -> Option<Arc<NtSemaphore>> { self.semaphore.clone() }
    /// Return the rendezvous point carried by a keyed-event object. # C: O(1)
    pub fn keyed_event(&self) -> Option<Arc<super::NtKeyedEvent>> { self.keyed_event.clone() }

    /// Return the thread-owned mutant primitive. # C: O(1)
    pub fn mutant(&self) -> Option<Arc<NtMutant>> { self.mutant.clone() }

    /// Apply the signal operation used by signal-and-wait. # C: O(1)
    pub fn signal_for_wait(&self, tid: u64) -> Result<(), NtSignalError> {
        match self.kind {
            NtObjectType::Event => self.event.as_ref().ok_or(NtSignalError::Unsupported)?.set(),
            NtObjectType::Semaphore => {
                if self.semaphore.as_ref().ok_or(NtSignalError::Unsupported)?.release(1).is_none() {
                    return Err(NtSignalError::LimitExceeded);
                }
            }
            NtObjectType::Mutant => {
                self.mutant.as_ref().ok_or(NtSignalError::Unsupported)?.release(tid)
                    .map_err(|_| NtSignalError::NotOwner)?;
            }
            _ => return Err(NtSignalError::Unsupported),
        }
        Ok(())
    }

    /// Wait blocks of the primitive this object signals through: its event,
    /// semaphore, mutant or terminal completion. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn wait_blocks(&self) -> Option<&super::WaitBlocks> {
        if let Some(event) = self.event.as_ref() { return Some(&event.blocks); }
        if let Some(semaphore) = self.semaphore.as_ref() { return Some(&semaphore.blocks); }
        if let Some(mutant) = self.mutant.as_ref() { return Some(mutant.blocks()); }
        self.termination().map(|done| done.blocks())
    }

    /// Terminal completion signaling this object: a thread object's task
    /// termination, or a process object's thread-group completion, which the
    /// last thread's retirement publishes, not the leader's. # C: O(1)
    pub fn termination(&self) -> Option<&NtCompletion> {
        let task = self.task.as_ref()?;
        Some(if self.kind == NtObjectType::Process { &task.thread_group.nt_process_done } else { &task.nt_termination })
    }

    /// Return the timer primitive carried by a timer object. # C: O(1)
    pub fn timer(&self) -> Option<Arc<NtTimer>> { self.timer.clone() }
    pub fn job(&self) -> Option<Arc<NtJob>> { self.job.clone() }
    /// The namespace object naming one pipe. # C: O(1)
    pub(super) fn new_named_pipe(id: u64, pipe: Arc<NtPipe>) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::NamedPipe, id, event: None, semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: Some(pipe), pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    pub fn pipe(&self) -> Option<Arc<NtPipe>> { self.pipe.clone() }
    pub fn pipe_endpoint(&self) -> Option<Arc<NtPipeEndpoint>> { self.pipe_endpoint.clone() }

    pub fn completion(&self) -> Option<Arc<NtCompletionPort>> { self.completion.clone() }
    /// Create an activation-context identity with one caller reference. # C: O(1)
    pub fn new_activation_context(id: u64) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::ActivationContext, id, event: None, semaphore: None,
            mutant: None, timer: None, completion: None, activation: Some(NtActivationContext::new()),
            token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None,
            symbolic_link: None, task: None, file_share: None, delete_on_close: None,
            desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }
    pub fn activation_context(&self) -> Option<Arc<NtActivationContext>> { self.activation.clone() }
    pub fn token(&self) -> Option<Arc<NtToken>> { self.token.clone() }
    pub fn duplicate_token(id: u64, token: Arc<NtToken>) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::Token, id, event: None, semaphore: None, mutant: None,
            timer: None, completion: None, activation: None, token: Some(token), job: None, pipe: None, pipe_endpoint: None, file: None, section: None, symbolic_link: None,
            task: None, file_info: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None })
    }

    /// Return the next armed timer deadline, or `None` for non-timers/disarmed timers. # C: O(1)
    pub fn timer_deadline(&self) -> Option<u64> { self.timer.as_ref().and_then(|timer| timer.deadline()) }

    /// Test whether this object currently satisfies a wait. # C: O(1)
    pub fn is_signaled(&self) -> bool {
        self.is_signaled_for(0)
    }

    /// Test wait readiness for the calling NT thread. # C: O(1)
    pub fn is_signaled_for(&self, tid: u64) -> bool {
        self.is_signaled_at(tid, 0)
    }

    /// Timer-aware readiness probe. `now_ns == 0` is reserved for callers
    /// that only inspect non-timer objects. A process or thread object is
    /// signaled, without being consumed, once its `termination` completes. # C: O(1)
    pub fn is_signaled_at(&self, tid: u64, now_ns: u64) -> bool {
        self.event.as_ref().map_or_else(|| self.semaphore.as_ref().map_or_else(|| self.mutant.as_ref().map_or_else(|| self.timer.as_ref().map_or(false, |t| now_ns != 0 && t.is_signaled_at(now_ns)), |m| m.is_signaled_for(tid)), |s| s.is_signaled()), |e| e.is_signaled())
            || self.termination().is_some_and(|done| done.is_complete())
    }

    /// Consume one wait signal from this object. # C: O(1)
    pub fn try_wait(&self) -> bool {
        self.try_wait_for(0)
    }

    /// Consume one wait signal for the calling NT thread. # C: O(1)
    pub fn try_wait_for(&self, tid: u64) -> bool {
        self.try_wait_at(tid, 0)
    }

    /// Consume readiness, including a timer due at `now_ns`. # C: O(1)
    pub fn try_wait_at(&self, tid: u64, now_ns: u64) -> bool {
        if let Some(m) = self.mutant.as_ref() { return m.try_acquire(tid) || self.termination().is_some_and(|done| done.is_complete()); }
        let _g = super::dispatcher::lock();
        self.try_wait_at_locked(tid, now_ns)
    }

    /// [`Self::try_wait_at`] under the held dispatcher lock; a mutant newly
    /// taken here is left for the caller to index. # C: O(1)
    pub(super) fn try_wait_at_locked(&self, tid: u64, now_ns: u64) -> bool {
        self.event.as_ref().map_or_else(|| self.semaphore.as_ref().map_or_else(|| self.mutant.as_ref().map_or_else(|| self.timer.as_ref().map_or(false, |t| now_ns != 0 && t.try_wait_at_locked(now_ns)), |m| m.try_acquire_locked(tid).is_some()), |s| s.try_wait_locked()), |e| e.try_wait_locked())
            || self.termination().is_some_and(|done| done.is_complete())
    }

    /// Return the canonical VFS open description carried by a file object. # C: O(1)
    pub fn file(&self) -> Option<vfs::FileRef> { self.file.clone() }
    /// Return the descriptor metadata retained at NT file creation. # C: O(1)
    pub fn file_info(&self) -> Option<NtFileInfo> { self.file_info }

    /// Return shared pending-delete state for a file object. # C: O(1)
    pub fn delete_on_close(&self) -> Option<Arc<NtDeleteOnClose>> { self.delete_on_close.clone() }

    /// Return the section backing for a section object. # C: O(1)
    pub fn section(&self) -> Option<Arc<NtSection>> { self.section.clone() }
    /// Return the symbolic-link target owner. # C: O(1)
    pub fn symbolic_link(&self) -> Option<Arc<NtSymbolicLink>> { self.symbolic_link.clone() }

    /// Return the scheduler task carried by a process or thread object. # C: O(1)
    pub fn task(&self) -> Option<Arc<Task>> { self.task.clone() }

    /// Create a console-device object; waits observe `sync`. # C: O(1)
    pub fn new_condrv(id: u64, object: super::condrv::ConDrvObject, sync: Option<Arc<NtEvent>>) -> Arc<Self> {
        Arc::new(Self { kind: NtObjectType::Device, id, event: sync, semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: Some(object), driver: None, registry_key: None })
    }
    /// Return the console-device payload. # C: O(1)
    pub fn condrv(&self) -> Option<&super::condrv::ConDrvObject> { self.condrv.as_ref() }
}

/// Failure classes for the signal half of a native signal-and-wait operation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtSignalError { Unsupported, LimitExceeded, NotOwner }
