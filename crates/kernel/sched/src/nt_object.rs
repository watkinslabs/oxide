//! Process-local NT object references and handle lifetime.
//!
//! Module manifest:
//! - object: native object identity, payloads, events, and semaphores.
//! - namespace: named-object namespace and publication.
//! - handle: process-local handle allocation; values are (slot + 1) << 2.
//! - file_share/file_delete: Windows file sharing and delete disposition.
//! - image_map: an image file's shared map address, held by its sections and views.
//! - file_open: one NT open of an inode: open count, byte-range lock identity, release per process.
//! - keyed_event: keyed-event rendezvous pairing and its blocking half.
//! - condrv: console device server, console and screen-buffer objects.
//! - driver: driver-host device manager, devices, device files and IRPs.
//! - mutant/timer/completion/token/job/activation/pipe: typed object state.
//! - socket: Windows socket objects (`\Device\Afd`), their state and held operations.
//! - debug: debug objects, their event queues and the debugged-process links.
//! - io_cancel: cancellation scope of a pending I/O operation and the
//!   object server's own cancellations (thread end, last process handle).
//! - wait_block: multi-object wait registrations woken by an object's signal.
//! - dispatcher: the signal-removal lock every select step holds.
//! - select: the one wait owner: test-and-satisfy, park, outcome order.
//! - registry_endpoint: one process's registry connection and its exchange gate.
//! - security: the stored security descriptor of each object identity.
//! - system_process: system-process marking and the shared shutdown event.
//! - tests: object identity, signaling, and handle lifetime coverage.

mod activation;
mod completion;
pub mod condrv;
mod debug;
mod desktop;
mod dispatcher;
pub mod driver;
mod file_delete;
mod file_open;
#[allow(dead_code)]
mod file_share;
mod handle;
pub mod image_map;
mod identity;
mod io_cancel;
mod job;
mod keyed_event;
pub mod mailslot;
mod mutant;
pub mod namespace;
mod object;
mod pipe;
mod registry_key;
mod registry_endpoint;
mod security;
mod select;
pub mod socket;
mod system_process;
mod timer;
mod token;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod wait_block;

pub use activation::NtActivationContext;
pub use debug::{resume_delayed_debug_events, attach as debug_attach, close as debug_close, debug_object, debugs_children, detach as debug_detach, generate as debug_generate,
    place_new_process as debug_place_new_process, set_debug_children, DebugData, DebugError, DebugLink, Effects as DebugEffects, NtDebugEvent,
    NtDebugObject, Taken as DebugTaken, WaitResult as DebugWait, DBG_CONTINUE, DBG_EXCEPTION_HANDLED, DBG_EXCEPTION_NOT_HANDLED, DBG_IDLE,
    DBG_REPLY_LATER, DBG_REPLY_PENDING, DEBUG_KILL_ON_CLOSE};
pub use completion::{NtCompletionPacket, NtCompletionPort, PortWait, Remover as CompletionRemover};
pub use desktop::{bootstrap_desktop, close_after_detach, RootRequest, DesktopBootstrap, DesktopBootstrapError, DesktopError, DesktopRoot, NtDesktop, ProcessDesktop, ThreadDesktop};
pub use namespace::{publish_desktop, publish_window_station, unlink_desktop, DesktopPublishError};
pub use file_delete::{NtDeleteOnClose, FILE_DISPOSITION_DELETE, FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_ON_CLOSE, FILE_DISPOSITION_POSIX_SEMANTICS};
pub use file_open::{release_process_locks, NtFileOpen};
pub use file_share::NtFileShare;
pub use identity::{group_process_object, process_object, process_object_of, thread_object, CanonicalObject};
pub use handle::{HandleEntry, HandleError, NtHandle, NtHandleTable, HANDLE_FLAG_INHERIT, HANDLE_FLAG_PROTECT_FROM_CLOSE};
pub use job::{assign as assign_job, breakaway_admitted, place_new_process, process_job,
    release_process as release_job_process, JobError, NtJob, NtJobLimits,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
    JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, JOB_OBJECT_MSG_EXIT_PROCESS, JOB_OBJECT_MSG_NEW_PROCESS};
pub use keyed_event::{key_is_aligned, match_index, KeyedOutcome, KeyedWaiter, NtKeyedEvent};
pub use mutant::{abandon_owned_mutants, server_count as mutant_server_count, NtMutant};
pub use security::SecurityCell;
pub use registry_endpoint::{ExchangeDebt, NtRegistryEndpoint, RegistryExchange, REGISTRY_CALL_WAIT};
pub use registry_key::{NtRegistryKey, NtRegistryTransport, RegistryWatch, RegistryWatchEnd};
pub use system_process::{is_system, make_system, shutdown_event, Marking};
pub use namespace::{create_event, create_keyed_event, create_semaphore, directory_entries, directory_path, unlink,
    lookup_as, lookup_name, publish_as, publish_name, publish_permanent_link, resolve_name, resolve_symbolic_links_as, resolve_parent_symbolic_links_as, NsName, session_base_named_objects, NameLookupError,
    OBJ_CASE_INSENSITIVE, BASE_NAMED_OBJECTS, SESSIONS, SESSION_BNO_LINKS, SYSTEM_SESSION, DEFAULT_SESSION,
    create_mailslot, create_unnamed_mailslot, lookup_mailslot, mailslot_name, create_pipe_instance, create_unnamed_pipe, published_pipe_name, lookup_directory, lookup_named, lookup_object, make_permanent, make_temporary, object_name, publish,
    release_pipe_instance, resolve_symbolic_links, resolve_parent_symbolic_links, DOS_DEVICES, MOUNT_MANAGER_DEVICE, MOUNT_MANAGER_LINK, NamedObjectState, SymbolicLinkResolutionError,
    MAX_SYMBOLIC_LINK_DEPTH};
pub use mailslot::{uapi as mailslot_uapi, NtMailslot, NtMailslotEnd, NtMailslotReader, NtMailslotWriter};
pub use object::{fd_sync, NtFsDevice, ChangeRecord, CompletionRefusal, DirName, DirSearch, DirWatch, DirWatchEnd, NotifySpec, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS, FILE_SKIP_SET_EVENT_ON_HANDLE, FILE_SKIP_SET_USER_EVENT_ON_FAST_IO, NtEvent, NtFileInfo, NtObject, NtObjectType, NtSection, NtSemaphore, NtSignalError, NtSymbolicLink, SectionMemory, type_stats, TypeStats, TYPE_NAMES};
pub use pipe::{uapi as pipe_uapi, IoIssuer as NtIoIssuer, Issued as NtPipeIssued, NtPipe, NtPipeConfig, NtPipeEndpoint, NtPipeInstance, NtPipeRetirement,
    NtPipeLocalInfo, NtPipePeek, NtPipeSide, NtPipeWait, PipeCompletion, PipeOp, PipeResult};
pub use io_cancel::{cancel_all as cancel_all_io, thread_exited as nt_thread_exited, IoCancel, IoOwner, STATUS_CANCELLED, STATUS_HANDLES_CLOSED};
pub use timer::{NtTimer, TimerApc, TimerClock, TIMEOUT_INFINITE};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use socket::NtSocket;
pub use select::acquire as acquire_mutant;
pub use select::{earliest as earliest_deadline, waitable, Satisfied, Select, SelectOp, SelectOutcome, WaitSlot};
pub use token::{allocate_luid, effective_token, inherit_process_token, process_token, set_process_token, set_thread_token, thread_token,
    BadImpersonationLevel, NtToken, NtTokenGroup, NtTokenPrivilege, TokenKind, SECURITY_ANONYMOUS, SECURITY_DELEGATION, SECURITY_IDENTIFICATION,
    SECURITY_IMPERSONATION, TOKEN_ELEVATION_TYPE_DEFAULT, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_LIMITED};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use wait_block::{watch_object, watch_process, WaitBlock, WaitBlocks};

#[cfg(test)]
#[path = "nt_object/tests.rs"]
mod tests;
