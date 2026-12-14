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
    /// One object type, named below `\ObjectTypes`.
    Type,
    /// A debug object a debugger reads state changes from.
    DebugObject,
    /// An ALPC connection port.
    AlpcPort,
    /// A user-APC reserve object (`NtAllocateReserveObject`).
    UserApcReserve,
    /// An I/O-completion reserve object (`NtAllocateReserveObject`).
    IoCompletionReserve,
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
    /// This open's NT byte-range lock identity; `None` for non-files.
    pub(super) file_open: Option<super::NtFileOpen>,
    pub(super) file_completion: Spinlock<FileCompletion, TaskListClass>,
    /// Directory search filter; `None` until the first directory query.
    pub(super) dir_query: Spinlock<DirState, TaskListClass>,
    /// Console-device payload; `None` for every other object.
    pub(super) condrv: Option<super::condrv::ConDrvObject>,
    /// Driver-host payload; `None` for every other object.
    pub(super) driver: Option<super::driver::DriverObject>,
    /// Registry service handle, connection and notification owner.
    pub(super) registry_key: Option<Arc<NtRegistryKey>>,
    /// Debug-object payload; `None` for every other object.
    pub(super) debug: Option<Arc<super::NtDebugObject>>,
    /// Name in its parent directory and, for a directory, its children.
    pub(super) ns: super::namespace::NsCell,
    /// Membership in the type's live object and handle counts.
    pub(super) type_count: type_info::TypeCount,
    /// Driver-host death notice (`driver::death`).
    pub(crate) kernel_death: super::driver::KernelObjectDeath,
    /// Unix path a file open of this device opens (`\Device\Null`).
    pub(super) unix_device: Option<&'static str>,
    /// Native device name presented by a file opened through that device.
    pub(super) native_device_name: Option<&'static str>,
    /// Mailslot reading end or writer; `None` for every other object.
    pub(super) mailslot_end: Option<Arc<super::NtMailslotEnd>>,
    /// An open of a file-system device itself; `None` for every other object.
    pub(super) fs_device: Option<NtFsDevice>,
    /// Create options retained by a file-system device open.
    pub(super) fs_options: Option<u32>,
    /// Windows socket payload (`\\Device\\Afd` open); `None` for every other object.
    pub(super) socket: Option<Arc<super::NtSocket>>,
    /// User-APC reserve binding; `None` for every other object.
    pub(super) apc_reserve: Option<Arc<crate::nt_apc::ApcReserve>>,
    /// Stored descriptor of an object whose identity is this object
    /// (`NtObject::security` names the cell of every other kind).
    pub(super) security: super::SecurityCell,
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
pub use dir_query::{ChangeRecord, DirName, DirSearch, DirWatch, DirWatchEnd, NotifySpec};
#[path = "object/section.rs"]
mod section;
pub use section::{NtSection, SectionMemory};
#[path = "object/event.rs"]
mod event;
pub use event::NtEvent;
#[path = "object/type_info.rs"]
mod type_info;
pub use type_info::{type_stats, TypeStats, TYPE_NAMES};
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
    pub(super) fn bare(kind: NtObjectType, id: u64) -> Self {
        Self { kind, id, event: None, semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: None, file_share: None, delete_on_close: None, file_open: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(FileCompletion::NONE), dir_query: Spinlock::new(DirState::NEW), condrv: None, driver: None, registry_key: None, debug: None, ns: super::namespace::NsCell::new(), type_count: type_info::TypeCount::new(kind), kernel_death: super::driver::KernelObjectDeath::new(), unix_device: None, native_device_name: None, mailslot_end: None, fs_device: None, fs_options: None, socket: None, apc_reserve: (kind == NtObjectType::UserApcReserve).then(|| Arc::new(crate::nt_apc::ApcReserve::new())), security: super::SecurityCell::new() }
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
        Arc::new(Self { event: Some(Arc::new(NtEvent::new(manual_reset, initial_state))), ..Self::bare(NtObjectType::Event, id) })
    }
    /// Create a counting semaphore object. # C: O(1)
    pub fn new_semaphore(id: u64, initial: i64, maximum: i64) -> Arc<Self> {
        Arc::new(Self { semaphore: Some(Arc::new(NtSemaphore::new(initial as u32, maximum as u32))), ..Self::bare(NtObjectType::Semaphore, id) })
    }
    /// Create a keyed-event rendezvous object. # C: O(1)
    pub fn new_keyed_event(id: u64) -> Arc<Self> {
        Arc::new(Self { keyed_event: Some(Arc::new(super::NtKeyedEvent::new())), ..Self::bare(NtObjectType::KeyedEvent, id) })
    }
    /// Create a thread-owned NT mutant. # C: O(1)
    pub fn new_mutant(id: u64, owner: Option<u64>) -> Arc<Self> {
        Arc::new(Self { mutant: Some(NtMutant::new_shared(owner)), ..Self::bare(NtObjectType::Mutant, id) })
    }
    /// Create a waitable NT timer object. # C: O(1)
    pub fn new_timer(id: u64, manual_reset: bool) -> Arc<Self> {
        Arc::new(Self { timer: Some(Arc::new(NtTimer::new(manual_reset))), ..Self::bare(NtObjectType::Timer, id) })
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
        Self::new_file_with_share_and_info_and_device(id, file, info, file_share, delete_on_close, None)
    }
    /// Create a file object while retaining an optional native device identity.
    /// # C: O(1)
    pub fn new_file_with_share_and_info_and_device(id: u64, file: vfs::FileRef, info: NtFileInfo,
                                                   file_share: Option<Arc<NtFileShare>>, delete_on_close: Option<Arc<NtDeleteOnClose>>,
                                                   native_device_name: Option<&'static str>) -> Arc<Self> {
        let file_open = Some(super::NtFileOpen::new(file.inode().clone()));
        Arc::new(Self { file: Some(file), file_info: Some(info), file_share, delete_on_close, file_open,
            native_device_name, event: Some(fd_sync()), ..Self::bare(NtObjectType::File, id) })
    }
    /// Create an anonymous section object. # C: O(1)
    pub fn new_section(id: u64, section: Arc<NtSection>) -> Arc<Self> {
        Arc::new(Self { section: Some(section), ..Self::bare(NtObjectType::Section, id) })
    }
    /// Create one symbolic-link object identity. # C: O(1)
    pub fn new_symbolic_link(id: u64, target: String) -> Arc<Self> {
        Arc::new(Self { symbolic_link: Some(NtSymbolicLink::new(target)), ..Self::bare(NtObjectType::SymbolicLink, id) })
    }
    /// Create a process object backed by the canonical scheduler task. # C: O(1)
    pub fn new_process(id: u64, task: Arc<Task>) -> Arc<Self> {
        Arc::new(Self { task: Some(task), ..Self::bare(NtObjectType::Process, id) })
    }
    /// Create a thread object backed by the canonical scheduler task. # C: O(1)
    pub fn new_thread(id: u64, task: Arc<Task>) -> Arc<Self> {
        Arc::new(Self { task: Some(task), ..Self::bare(NtObjectType::Thread, id) })
    }
    /// Create a device whose file open opens Unix path `path`. # C: O(1)
    pub fn new_unix_device(id: u64, path: &'static str) -> Arc<Self> { Arc::new(Self { unix_device: Some(path), ..Self::bare(NtObjectType::Device, id) }) }
    /// Create a Windows socket file object; waits on it observe its sync. # C: O(1)
    pub fn new_socket(id: u64, socket: Arc<super::NtSocket>, options: u32) -> Arc<Self> {
        let info = NtFileInfo { fd_type: NtFileInfo::FD_TYPE_SOCKET, cacheable: 0, options };
        Arc::new(Self { socket: Some(socket), file_info: Some(info), event: Some(fd_sync()), ..Self::bare(NtObjectType::File, id) })
    }
    /// The binding a user-APC reserve object carries; a user-APC reserve
    /// object has one from creation. # C: O(1)
    pub fn apc_reserve(&self) -> Option<&Arc<crate::nt_apc::ApcReserve>> { self.apc_reserve.as_ref() }
    /// The socket a socket file object carries. # C: O(1)
    pub fn socket(&self) -> Option<&Arc<super::NtSocket>> { self.socket.as_ref() }
    /// Unix path a file open of this device opens. # C: O(1)
    pub fn unix_device(&self) -> Option<&'static str> { self.unix_device }
    /// Native object name of a file opened through a device. # C: O(1)
    pub fn native_device_name(&self) -> Option<&'static str> { self.native_device_name }
    /// Handles to this object across every process table. # C: O(1)
    pub fn handle_count(&self) -> u32 { self.handle_refs.load(core::sync::atomic::Ordering::Acquire) }
    /// Return the object's NT type. # C: O(1)
    pub fn kind(&self) -> NtObjectType { self.kind }
    /// Return the subsystem-owned stable identity. # C: O(1)
    pub fn id(&self) -> u64 { self.id }
    /// Create a debug object with `flags`; waits observe its event signal. # C: O(1)
    pub fn new_debug_object(id: u64, flags: u32) -> Arc<Self> {
        let debug = super::NtDebugObject::new(flags);
        let object = Arc::new(Self { event: Some(debug.sync()), debug: Some(Arc::clone(&debug)), ..Self::bare(NtObjectType::DebugObject, id) });
        debug.set_object(&object);
        object
    }
    /// The debug object a debug-object handle names. # C: O(1)
    pub fn debug(&self) -> Option<Arc<super::NtDebugObject>> { self.debug.clone() }
    /// Return the registry key payload carried by a key object. # C: O(1)
    pub fn registry_key(&self) -> Option<Arc<NtRegistryKey>> { self.registry_key.clone() }
    /// The event of an event object; `None` for every other kind, including
    /// one that signals through an internal sync. # C: O(1)
    pub fn event(&self) -> Option<Arc<NtEvent>> { if self.kind == NtObjectType::Event { self.event.clone() } else { None } }
    /// The internal sync a file, pipe end, device, job or debug object
    /// signals waits through; `None` for an event and for objects with their
    /// own sync primitive. # C: O(1)
    pub fn sync(&self) -> Option<Arc<NtEvent>> { if self.kind == NtObjectType::Event { None } else { self.event.clone() } }
    /// Return the semaphore primitive carried by a semaphore object. # C: O(1)
    pub fn semaphore(&self) -> Option<Arc<NtSemaphore>> { self.semaphore.clone() }
    /// Return the rendezvous point carried by a keyed-event object. # C: O(1)
    pub fn keyed_event(&self) -> Option<Arc<super::NtKeyedEvent>> { self.keyed_event.clone() }

    /// Return the thread-owned mutant primitive. # C: O(1)
    pub fn mutant(&self) -> Option<Arc<NtMutant>> { self.mutant.clone() }

    /// Apply the signal operation used by signal-and-wait. # C: O(1)
    pub fn signal_for_wait(&self, tid: u64) -> Result<(), NtSignalError> {
        match self.kind {
            NtObjectType::Event => { self.event.as_ref().ok_or(NtSignalError::Unsupported)?.set(); }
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

    /// Wait blocks of the sync this object signals through: its event or
    /// internal sync, semaphore, mutant, timer, completion port or terminal
    /// completion. A keyed event has none: it is always signaled. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn wait_blocks(&self) -> Option<&super::WaitBlocks> {
        if let Some(event) = self.event.as_ref() { return Some(&event.blocks); }
        if let Some(semaphore) = self.semaphore.as_ref() { return Some(&semaphore.blocks); }
        if let Some(mutant) = self.mutant.as_ref() { return Some(mutant.blocks()); }
        if let Some(timer) = self.timer.as_ref() { return Some(&timer.blocks); }
        if let Some(port) = self.completion.as_ref() { return Some(port.blocks()); }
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
        Arc::new(Self { pipe: Some(pipe), ..Self::bare(NtObjectType::NamedPipe, id) })
    }
    pub fn pipe(&self) -> Option<Arc<NtPipe>> { self.pipe.clone() }
    pub fn pipe_endpoint(&self) -> Option<Arc<NtPipeEndpoint>> { self.pipe_endpoint.clone() }

    pub fn completion(&self) -> Option<Arc<NtCompletionPort>> { self.completion.clone() }
    /// Create an activation-context identity with one caller reference. # C: O(1)
    pub fn new_activation_context(id: u64) -> Arc<Self> {
        Arc::new(Self { activation: Some(NtActivationContext::new()), ..Self::bare(NtObjectType::ActivationContext, id) })
    }
    pub fn activation_context(&self) -> Option<Arc<NtActivationContext>> { self.activation.clone() }
    pub fn token(&self) -> Option<Arc<NtToken>> { self.token.clone() }
    pub fn duplicate_token(id: u64, token: Arc<NtToken>) -> Arc<Self> {
        Arc::new(Self { token: Some(token), ..Self::bare(NtObjectType::Token, id) })
    }

    /// Return the next armed timer deadline, or `None` for non-timers/disarmed timers. # C: O(1)
    pub fn timer_deadline(&self) -> Option<u64> { self.timer.as_ref().and_then(|timer| timer.deadline()) }

    /// Whether this object would satisfy a wait by thread `tid` at
    /// `now_ns` (0: timers are not evaluated); consumes nothing. # C: O(1)
    pub fn is_signaled_at(&self, tid: u64, now_ns: u64) -> bool {
        let _g = super::dispatcher::lock();
        self.is_signaled_locked(tid, now_ns)
    }

    /// [`Self::is_signaled_at`] for a non-timer peek. # C: O(1)
    pub fn is_signaled(&self) -> bool { self.is_signaled_at(0, 0) }

    /// Readiness under the held dispatcher lock. A process or thread object
    /// is signaled once its termination completes, a completion port while
    /// it holds a packet or after its last handle closed, a keyed event always. # C: O(1)
    pub(super) fn is_signaled_locked(&self, tid: u64, now_ns: u64) -> bool {
        if let Some(event) = self.event.as_ref() { return event.is_signaled(); }
        if let Some(semaphore) = self.semaphore.as_ref() { return semaphore.is_signaled(); }
        if let Some(mutant) = self.mutant.as_ref() { return mutant.is_signaled_for(tid); }
        if let Some(timer) = self.timer.as_ref() { return timer.is_signaled_locked(now_ns); }
        if let Some(port) = self.completion.as_ref() { return port.is_signaled(); }
        if self.keyed_event.is_some() { return true; }
        self.termination().is_some_and(|done| done.is_complete())
    }

    /// Consume one wait signal under the held dispatcher lock; a mutant is
    /// acquired by the select itself. # C: O(1)
    pub(super) fn try_wait_at_locked(&self, tid: u64, now_ns: u64) -> bool {
        if let Some(event) = self.event.as_ref() { return event.try_wait_locked(); }
        if let Some(semaphore) = self.semaphore.as_ref() { return semaphore.try_wait_locked(); }
        if let Some(timer) = self.timer.as_ref() { return timer.try_wait_at_locked(now_ns); }
        self.is_signaled_locked(tid, now_ns)
    }

    /// Return the canonical VFS open description carried by a file object. # C: O(1)
    pub fn file(&self) -> Option<vfs::FileRef> { self.file.clone() }
    /// Return the descriptor metadata retained at NT file creation. # C: O(1)
    pub fn file_info(&self) -> Option<NtFileInfo> { self.file_info }

    /// This file object's NT byte-range lock identity. # C: O(1)
    pub fn file_open(&self) -> Option<&super::NtFileOpen> { self.file_open.as_ref() }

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
        Arc::new(Self { event: sync, condrv: Some(object), ..Self::bare(NtObjectType::Device, id) })
    }
    /// Return the console-device payload. # C: O(1)
    pub fn condrv(&self) -> Option<&super::condrv::ConDrvObject> { self.condrv.as_ref() }
}

/// A file-system device an open names itself: the open is a file object,
/// whose generic rights map as a file's. The named-pipe device named with a
/// trailing separator opens its root directory, which `FSCTL_PIPE_WAIT`
/// is issued on.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtFsDevice { NamedPipe, NamedPipeRoot, Mailslot, MountManager, PhysicalDrive, Volume(u8) }

impl NtFsDevice {
    /// The device's object path. # C: O(1)
    pub const fn path(self) -> &'static str {
        match self {
            Self::NamedPipe | Self::NamedPipeRoot => super::pipe::uapi::NAMED_PIPE_DEVICE,
            Self::Mailslot => super::mailslot::uapi::MAILSLOT_DEVICE,
            Self::MountManager => super::namespace::MOUNT_MANAGER_DEVICE,
            Self::PhysicalDrive => "\\Device\\Harddisk0",
            Self::Volume(_) => "\\Device\\HarddiskVolume",
        }
    }
}

impl NtObject {
    /// A file object opening device `device` itself; waits find it signaled.
    /// # C: O(1)
    pub fn new_fs_device_file(id: u64, device: NtFsDevice, options: u32) -> Arc<Self> {
        Arc::new(Self { fs_device: Some(device), fs_options: Some(options), event: Some(fd_sync()), ..Self::bare(NtObjectType::File, id) })
    }
    /// The device a device-file object opens. # C: O(1)
    pub fn fs_device(&self) -> Option<NtFsDevice> { self.fs_device }
    pub fn fs_device_options(&self) -> Option<u32> { self.fs_options }
    /// A mailslot end's file object; waits observe its own sync. # C: O(1)
    pub fn new_mailslot_end(id: u64, end: super::NtMailslotEnd) -> Arc<Self> {
        Arc::new(Self { mailslot_end: Some(Arc::new(end)), event: Some(fd_sync()), ..Self::bare(NtObjectType::File, id) })
    }
    /// The mailslot end of a mailslot or writer handle. # C: O(1)
    pub fn mailslot_end(&self) -> Option<Arc<super::NtMailslotEnd>> { self.mailslot_end.clone() }
    /// The mailslot a mailslot or writer handle names. # C: O(1)
    pub fn mailslot(&self) -> Option<Arc<super::NtMailslot>> { self.mailslot_end.as_ref().map(|end| Arc::clone(end.slot())) }
}

/// Internal sync of a file or pipe end: manual-reset, signaled while no
/// queued I/O on the object is outstanding. # C: O(1)
pub fn fd_sync() -> Arc<NtEvent> { NtEvent::new_shared(true, true) }

/// Failure classes for the signal half of a native signal-and-wait operation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtSignalError { Unsupported, LimitExceeded, NotOwner }
