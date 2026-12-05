use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};
use sync::{Spinlock, TaskList as TaskListClass, ThreadGroupSched};
pub mod child_acct;
mod exec;
pub mod group_acct;
pub mod shared_signal;
mod nt_thread_start;
mod nt_console;
mod nt_peb_lock;
mod nt_io;
use crate::pid::PidIdentity;
use crate::timer_model::slots::TimerTable;
use crate::Task;
/// Reserved initial bit for the native Windows diagnostic event set.
pub const NT_WINDOWS_MILESTONE_INITIAL: u8 = 1;
/// Every real internal exit status is non-negative
/// (`crate::exit::status`), so no group death can spell this value.
const GROUP_EXIT_UNSET: i32 = i32::MIN;
/// Result of retiring one task from its thread group after context handoff.
pub enum ExitDisposition {
    AlreadyRetired,
    ReleasedThread,
    DeferredLeader,
    WaitableLeader(Arc<Task>),
}
/// Stable thread-group owner shared by all member tasks.
pub struct ThreadGroup {
    leader: Arc<PidIdentity>,
    /// Process-wide POSIX timers (`timer_create(2)`). Linux keeps these in
    /// `signal_struct`, shared by the whole thread group — and so do we now.
    ///
    /// They previously lived on the *leader's* `Task` and every access resolved
    /// the leader through the global task registry: `timer_owner` →
    /// `registry::lookup` → `REG.lock()` plus an O(N) scan. Two hard-IRQ paths
    /// did that on EVERY tick (`deadline::rearm_local`, `cpustat::account_timer_irq`)
    /// for any thread that is not its group leader — i.e. constantly. `REG` is a
    /// plain lock held by fork/exit/execve with IRQs enabled, so the tick could
    /// preempt a holder and wedge that CPU permanently (`06§3.1`).
    ///
    /// Every member already holds an `Arc<ThreadGroup>`, so reaching them here
    /// is O(1) with no lock and no lookup — the same directness Linux gets from
    /// `task->signal`.
    ///
    /// Mutation is serialized by `timers::backend`'s STATE lock, exactly as it
    /// was when the array lived on the leader.
    ///
    /// Grows on demand (`timers::slots`): Linux allocates each `k_itimer` from
    /// its own slab with no per-process ceiling, so a fixed array would EAGAIN
    /// a process that legitimately holds more timers than the initial working
    /// set.
    pub posix_timers: UnsafeCell<TimerTable>,
    /// Process-wide resource limits (Linux `signal_struct.rlim`). 16 slots
    /// indexed by `RLIMIT_*`, each `(cur, max)`.
    ///
    /// Linux keeps rlimits on `signal_struct`, so every thread of a process
    /// observes ONE table: `setrlimit(2)` in one thread is immediately visible
    /// to its siblings, and `RLIMIT_NOFILE`/`RLIMIT_STACK` are properties of the
    /// process, not of whichever thread happened to raise them. Holding them
    /// per-`Task` gave each `CLONE_THREAD` sibling a private copy — a split
    /// source of truth that made `getrlimit(2)` answer stale after a sibling's
    /// `setrlimit(2)`.
    ///
    /// `fork(2)` gets a fresh `ThreadGroup` and copies the parent's table
    /// (Linux `copy_signal`); `CLONE_THREAD` shares this one.
    ///
    /// Spinlock-protected: `prlimit64(2)` and `sched_setattr(2)` read/write an
    /// ARBITRARY target's limits from the caller's own CPU.
    pub rlimits: Spinlock<[(u64, u64); crate::rlimit::rlim::COUNT], TaskListClass>,
    /// Process-local NT handle table; clone-threads share it, fork creates a
    /// fresh table through `ThreadGroup::new`, matching native process scope.
    pub nt_handles: crate::nt_object::NtHandleTable,
    /// Job this NT process belongs to; written only by the job forest owner.
    pub(crate) nt_job: Spinlock<Option<Arc<crate::nt_object::NtJob>>, TaskListClass>,
    /// Primary NT token; owned by `nt_object::token::owner`.
    pub(crate) nt_token: Spinlock<Option<Arc<crate::nt_object::NtToken>>, TaskListClass>,
    /// Stored security descriptor of this process's object.
    pub nt_security: crate::nt_object::SecurityCell,
    /// The last thread retired: a job termination no longer kills it.
    pub(crate) nt_ended: AtomicBool,
    /// Process-wide NT suspend depth (`NtSuspendProcess`, a queued debug
    /// event), apart from each thread's own (`Task::nt_suspend_count`): a
    /// thread is suspended while either is non-zero, system threads only by
    /// their own (`live::nt_suspend`).
    pub(crate) nt_process_suspend: AtomicU32,
    /// Debug object this process is debugged by (`nt_object::debug`).
    pub(crate) nt_debug: Spinlock<crate::nt_object::DebugLink, TaskListClass>,
    /// Process id an NT creation named as this process's parent; zero when
    /// no NT creator made it.
    pub nt_parent_pid: AtomicU32,
    pub nt_window_station: Spinlock<Option<Arc<crate::nt_object::NtObject>>, TaskListClass>,
    /// Console this NT process is attached to (`nt_console`).
    nt_console: Spinlock<Option<Arc<crate::nt_object::condrv::ConDrvConsole>>, TaskListClass>,
    pub nt_default_desktop: Spinlock<crate::nt_object::ProcessDesktop, TaskListClass>,
    /// Recursive process-wide lock protecting the native PEB loader state:
    /// a mutant object, acquired through the one select owner.
    nt_peb_lock: Arc<crate::nt_object::NtObject>,
    /// Objects this process issued NT I/O on (`thread_group/nt_io`).
    nt_io: Spinlock<Vec<alloc::sync::Weak<crate::nt_object::NtObject>>, TaskListClass>,
    /// Process-local Windows DLL-directory override, encoded as UTF-16 bytes.
    pub nt_dll_directory: Spinlock<Vec<u8>, TaskListClass>,
    /// Process-local `LdrAddDllDirectory` entries as `(cookie, UTF-16 path)`.
    pub nt_dll_directories: Spinlock<Vec<(u64, Vec<u8>)>, TaskListClass>,
    pub nt_dll_directory_next: AtomicU64,
    /// Module base and loader reference count; `-1` is the pinned state.
    pub nt_module_refs: Spinlock<Vec<(u64, i32)>, TaskListClass>,
    /// Canonical mutable PE module catalog shared by the process's NT threads.
    /// The lock permits loader publication without a shadow module registry.
    pub nt_module_catalog: Spinlock<Option<Arc<Spinlock<pe::catalog::ModuleCatalog, TaskListClass>>>, TaskListClass>,
    /// The file the catalog's runtime module was read from, when the launch
    /// named one: the runtime image of this process and of every child it
    /// creates, named by the debug events for that image.
    pub nt_runtime_file: Spinlock<Option<vfs::FileRef>, TaskListClass>,
    /// The file the runtime module's bytes are; its pages back every start view of it.
    pub nt_runtime_pages: Spinlock<Option<vfs::FileRef>, TaskListClass>,
    /// Search order for Wine builtin ELF modules, recorded at the NT launch
    /// and inherited by NT children; libraries are read on demand at load.
    pub nt_unixlib_search: Spinlock<Option<Arc<elf::UnixlibSearch>>, TaskListClass>,
    /// Native bootstrap admitted with the NT launch request, shared by NT children.
    pub nt_bootstrap: Spinlock<Option<Arc<crate::nt_bootstrap::NtBootstrap>>, TaskListClass>,
    /// Runtime entries every thread of this process starts through (`nt_thread_start`).
    nt_thread_start: Spinlock<Option<pe::nt_context::RuntimeThreadStart>, TaskListClass>,
    /// This process's own registry connection. A launch admits the stream
    /// the launcher connected under its own credentials and namespaces; an NT
    /// child gets a new connection to the same service, made in its creator's
    /// context, so no stream is ever shared between processes.
    pub nt_registry_endpoint: Spinlock<Option<Arc<crate::nt_object::NtRegistryEndpoint>>, TaskListClass>,
    /// Modules whose `DLL_THREAD_ATTACH`/`DETACH` callbacks are disabled.
    pub nt_module_no_thread_calls: Spinlock<Vec<u64>, TaskListClass>,
    /// Process-owned Wine client procedure tables initialized by user32.
    /// The six values are `(A, A_bytes, W, W_bytes, workers, workers_bytes)`.
    pub nt_user_pfn: Spinlock<Option<[u64; 6]>, TaskListClass>,
    /// Process-owned win32u client-publication module handle.
    pub nt_user_module: Spinlock<Option<u64>, TaskListClass>,
    pub nt_atoms: Spinlock<Vec<Vec<u8>>, TaskListClass>, pub nt_atom_table: Spinlock<bool, TaskListClass>,
    /// Owner and recursion depth of the process heap lock: `(tid, depth)`.
    pub nt_heap_lock: Spinlock<Option<(u64, u32)>, TaskListClass>,
    /// The process heap: reserved regions carved into blocks. Created on the
    /// first heap call, torn down with the address space.
    pub nt_heap: Spinlock<Option<ntheap::Heap>, TaskListClass>,
    /// Process-owned native callback registrations and their typed schedules.
    pub nt_callbacks: Spinlock<Vec<crate::nt_callback::Registration>, TaskListClass>,
    /// Unwind function tables registered for dynamically generated code.
    pub nt_function_tables: Spinlock<Vec<crate::nt_function_table::Entry>, TaskListClass>,
    pub nt_wait_next: AtomicU64,
    pub nt_search_path_mode: AtomicU32,
    /// `SEM_*` hard-error mode of this NT process; zero reports every error.
    pub nt_hard_error_mode: AtomicU32,
    /// Process-wide default DLL search flags selected by the NT loader.
    pub nt_default_dll_search_flags: AtomicU32,
    pub nt_unhandled_filter: AtomicU64,
    /// Process-local native Windows diagnostic event bits.
    /// Stored with the NT process state so concurrent personalities cannot
    /// reset or consume another process's acceptance trace.
    pub nt_windows_milestone: AtomicU8,
    /// Process-preferred Windows UI language multi-string and input mode.
    pub nt_process_ui_languages: Spinlock<(u32, Vec<u16>), TaskListClass>,
    /// Windows system locale, user locale, and user interface language of this
    /// process. Zero means the process has not replaced that value and reads
    /// back the one beneath it.
    pub nt_system_lcid: AtomicU32,
    pub nt_user_lcid: AtomicU32,
    pub nt_user_ui_language: AtomicU32,
    /// Linux `signal_struct::timer_create_restore_ids`
    /// (`prctl(PR_TIMER_CREATE_RESTORE_IDS)`). While set, `timer_create(2)`
    /// reads its `timer_t __user *` OUT parameter as an IN parameter — the id
    /// the caller wants the new timer to receive — which is how
    /// checkpoint/restore recreates a process' timers under their old ids.
    /// Process-wide, and reset to 0 by execve exactly as Linux resets it.
    pub timer_create_restore_ids: AtomicBool,
    /// POSIX process-group identity (Linux
    /// `signal_struct::pids[PIDTYPE_PGID]`). Every
    /// thread of a process is in ONE process group — `setpgid(2)` moves the
    /// whole process, never a single thread — so this is process-wide state,
    /// exactly like the `posix_timers` above. It previously lived on `Task`
    /// and was byte-copied per thread at `CLONE_THREAD`, which made a threaded
    /// process's `setpgid` visible only to the thread that ran it: `kill(-pgid)`
    /// and tty job control then reached a subset of the process. This is an
    /// `Arc<PidIdentity>`, not a cached number: membership, tty ownership and
    /// `/proc` share object identity, while namespace numbers are derived only
    /// at UAPI boundaries (Linux `pid_vnr`).
    pgrp: Spinlock<Arc<PidIdentity>, TaskListClass>,
    /// POSIX session identity (Linux `signal_struct::pids[PIDTYPE_SID]`).
    /// Process-wide for the same reason as `pgrp`, and likewise translated to
    /// a namespace-relative number only at a UAPI boundary.
    session: Spinlock<Arc<PidIdentity>, TaskListClass>,
    /// Linux `signal_struct::leader` — set exactly once by `setsid(2)`. Gates
    /// the `setsid` EPERM re-entry check and the `setpgid` "target is a session
    /// leader" EPERM.
    session_leader: AtomicBool,
    /// Linux `signal_struct::is_child_subreaper` — `prctl(PR_SET_CHILD_SUBREAPER)`.
    /// Process-wide, not per-thread: any thread may set it and every thread of
    /// the process is then a candidate reaper. `find_new_reaper` walks the
    /// ancestor chain looking for this flag before falling back to init, which
    /// is what makes `systemd --user` collect its session's orphans instead of
    /// leaking them to PID 1.
    is_child_subreaper: AtomicBool,
    /// Linux `signal_struct::exec_update_lock`. Held for WRITE across execve's
    /// point of no return and by Landlock TSYNC; contention there makes the
    /// later writer restart so it can first run task work queued by the current
    /// transaction. Held for READ by every caller that judges this process'
    /// credentials and then acts on them (`pidfd_getfd`), so the judgement and
    /// the act cannot straddle an exec that changes those credentials.
    ///
    /// A sleeping semaphore, not a spinlock: the write span covers the address
    /// space swap, the fd-table unshare and the credential commit, which
    /// allocate, fault and may be preempted.
    exec_update: crate::rwsem::RwSem<()>,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    exec_wait: crate::live::WaitList,
    state: Spinlock<ThreadGroupState, TaskListClass>,
    nt_sched: Spinlock<crate::nt::NtProcessState, ThreadGroupSched>,
    /// Linux `signal_struct::group_exit_code` and its `SIGNAL_GROUP_EXIT`
    /// flag fused into one word: the status EVERY thread of this group
    /// reports, in `crate::exit::status`' internal encoding, whatever signal
    /// individually cut each thread down. [`GROUP_EXIT_UNSET`] stands for the
    /// flag being clear; every real status is non-negative, so the sentinel
    /// cannot collide.
    ///
    /// One word rather than a flag/value pair so the latch is a single
    /// `compare_exchange` — a loser can never transiently publish its own
    /// code over the winner's. Lock-free rather than a `state` field because
    /// the reap path reads it while holding the `ZOMBIES` list, another
    /// `TaskList`-class lock (`06§3.6` forbids that nesting).
    group_exit_code: AtomicI32,
    /// NT process exit code (`nt_exit`), independent of the Linux status.
    pub nt_exit_code: crate::nt_exit::ProcessExitCode,
    /// NT process-object signal: completed by `finish_exit` when the last
    /// thread retires, never by the leader alone (`nt_termination`).
    pub nt_process_done: crate::nt_termination::NtCompletion,
    /// This process's one NT process object, held weakly.
    pub nt_process_object: crate::nt_object::CanonicalObject,
    /// Linux `signal_struct::group_stop_count` — how many threads of this
    /// process still owe the group stop in progress a stop. Seeded when the
    /// stop is initiated and decremented by each thread as it parks; the one
    /// that drives it to zero completes the stop and is the ONE that reports
    /// `CLD_STOPPED` to the real parent. Without the counter every thread of a
    /// threaded process reported its own stop, so a shell saw N `SIGCHLD`s for
    /// one `^Z`.
    group_stop_count: AtomicU32,
    /// Linux `signal_struct::flags & SIGNAL_STOP_STOPPED` — the group stop has
    /// completed and been reported. A thread joining an already-completed stop
    /// owes nobody a second `CLD_STOPPED`; the latch drops on SIGCONT.
    stop_stopped: AtomicBool,
    /// Linux `signal_struct::shared_pending.signal` — the PROCESS-directed
    /// pending bitmap, the set `kill(2)`/`kill_pgrp`/`sigqueue(3)` post into
    /// and that ANY thread of the group may dequeue from. See
    /// `thread_group/shared_signal.rs` for why it cannot live on the leader's
    /// `Task`.
    shared_pending: AtomicU64,
    /// Linux `signal_struct::shared_pending.list` — the queued `siginfo_t`
    /// records behind `shared_pending`, same per-signal shape and depth policy
    /// as the thread-private set (`crate::sigqueue::SigQueues`).
    shared_sigqueue: crate::sigqueue::SigQueues,
    /// Linux `sighand_struct::signalfd_wqh` — the ONE readiness source every
    /// `signalfd` in this process waits on. Per PROCESS, not per thread,
    /// because a signalfd reads `private | shared`: an edge raised on one
    /// thread's private send must reach a sibling's poller, and a
    /// process-directed send has no thread of its own to raise it on.
    signalfd_poll: alloc::sync::Arc<vfs::PollSubscribers>,
    /// Linux `signal_struct::tty` — the CONTROLLING TERMINAL, POSIX
    /// §11.1.3. A controlling terminal belongs to the process (and through
    /// its session, to every process in that session): `setsid(2)` drops it
    /// process-wide via `proc_clear_tty(group_leader)`, `TIOCSCTTY` claims it
    /// process-wide, and a hangup revokes it process-wide. Holding it
    /// per-`Task` gave each `CLONE_THREAD` sibling a private copy — the same
    /// split source of truth `pgid`/`sid` above were moved here to fix:
    /// `setsid` in one thread left its siblings still pointing at the old
    /// terminal, and `/dev/tty` then resolved differently per thread of one
    /// process.
    ///
    /// Spinlock rather than the old `UnsafeCell`: the hangup walk clears an
    /// ARBITRARY process's terminal from whichever CPU processed the hangup,
    /// so the single-mutator argument that held for a per-task cell does not
    /// hold for shared process state.
    ctty: Spinlock<Option<vfs::InodeRef>, TaskListClass>,
    /// Linux `signal_struct::tty_old_pgrp`: the foreground process group this
    /// session's terminal had at the moment it was hung up under us, 0 when
    /// none was saved. Recorded for session LEADERS only, by the hangup walk.
    /// The one reader is a leader's exit with no controlling terminal left,
    /// which owes that group SIGHUP+SIGCONT — without it a job stopped at the
    /// instant of a carrier drop stays stopped with nothing able to resume it.
    tty_old_pgrp: Spinlock<Option<Arc<PidIdentity>>, TaskListClass>,
    pub(crate) prev_cputime: crate::cpustat::PreviousCpuTime,
    user_ns: AtomicU64,
    system_ns: AtomicU64,
    /// Linux `signal_struct::sum_sched_runtime` — the process-wide scheduler
    /// runtime total `CLOCK_PROCESS_CPUTIME_ID` samples. A SEPARATE quantity
    /// from `user_ns + system_ns`, which are tick-sampled: this is summed at
    /// nanosecond precision from every member's schedule-out. Charged at the
    /// same instant as the per-task total, so it already covers exited threads
    /// and needs no registry walk — the shape `charge_cpu` and `GroupAcct`
    /// already use.
    sched_runtime_ns: AtomicU64,
    /// Linux `signal_struct`'s `c*` counters — every reaped child's resource
    /// use. Process-wide: whichever thread reaps a child, all its siblings'
    /// `getrusage(RUSAGE_CHILDREN)` / `times(2)` must see the cost.
    child_acct: child_acct::ChildAcct,
    /// Linux `signal_struct`'s own-process fault / block-I/O / context-switch
    /// counters — the `RUSAGE_SELF` half that is not CPU time.
    group_acct: group_acct::GroupAcct,
}
struct ThreadGroupState {
    live: u32,
    pending_leader: Option<Arc<Task>>,
}
// SAFETY: the only interior-mutable field is `posix_timers`, whose every access
// is serialized by `timers::backend`'s STATE lock — the same discipline that
// applied when the array lived on `Task` (which is `Sync` for the same reason).
unsafe impl Sync for ThreadGroup {}
/// Hand a retiring task's reference to the deferred drainer rather than
/// dropping it here. `finish_exit` runs on the dying task's exit path, where a
/// drop that turned out to be the last one would run the whole teardown
/// cascade under a task that has not finished exiting yet; the switch tail
/// hands over the same way (Linux `put_task_struct_rcu_user`). Without a
/// scheduler compiled in there is no drainer to hand it to.
/// # C: O(1)
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
fn release_reference(task: Arc<Task>) { crate::live::zombies::reclaim::defer_release(task) }
#[cfg(not(any(target_os = "oxide-kernel", test, feature = "hosted")))]
fn release_reference(_task: Arc<Task>) {}
impl ThreadGroup {
    /// Create a one-task group around its leader PID identity. # C: O(1)
    pub fn new(leader: Arc<PidIdentity>) -> Self {
        let pid = leader.tid;
        Self {
            pgrp: Spinlock::new(Arc::clone(&leader)),
            session: Spinlock::new(Arc::clone(&leader)),
            leader,
            posix_timers: UnsafeCell::new(TimerTable::default()),
            rlimits: Spinlock::new(crate::rlimit::DEFAULT_RLIMITS),
            nt_handles: crate::nt_object::NtHandleTable::for_process(pid),
            nt_job: Spinlock::new(None),
            nt_token: Spinlock::new(None),
            nt_security: crate::nt_object::SecurityCell::new(),
            nt_ended: AtomicBool::new(false),
            nt_process_suspend: AtomicU32::new(0),
            nt_debug: Spinlock::new(crate::nt_object::DebugLink::default()),
            nt_parent_pid: AtomicU32::new(0),
            nt_window_station: Spinlock::new(None),
            nt_console: Spinlock::new(None),
            nt_default_desktop: Spinlock::new(crate::nt_object::ProcessDesktop::new()),
            nt_peb_lock: crate::nt_object::NtObject::new_mutant(0, None),
            nt_io: Spinlock::new(Vec::new()),
            nt_dll_directory: Spinlock::new(Vec::new()),
            nt_dll_directories: Spinlock::new(Vec::new()), nt_dll_directory_next: AtomicU64::new(1),
            nt_module_refs: Spinlock::new(Vec::new()),
            nt_module_catalog: Spinlock::new(None),
            nt_runtime_file: Spinlock::new(None),
            nt_runtime_pages: Spinlock::new(None),
            nt_unixlib_search: Spinlock::new(None),
            nt_bootstrap: Spinlock::new(None), nt_thread_start: Spinlock::new(None),
            nt_registry_endpoint: Spinlock::new(None),
            nt_module_no_thread_calls: Spinlock::new(Vec::new()),
            nt_user_pfn: Spinlock::new(None),
            nt_user_module: Spinlock::new(None),
            nt_atoms: Spinlock::new(Vec::new()), nt_atom_table: Spinlock::new(false),
            nt_heap_lock: Spinlock::new(None),
            nt_heap: Spinlock::new(None),
            nt_callbacks: Spinlock::new(Vec::new()), nt_function_tables: Spinlock::new(Vec::new()), nt_wait_next: AtomicU64::new(1),
            nt_search_path_mode: AtomicU32::new(0),
            nt_hard_error_mode: AtomicU32::new(0),
            nt_default_dll_search_flags: AtomicU32::new(0),
            nt_unhandled_filter: AtomicU64::new(0),
            nt_windows_milestone: AtomicU8::new(NT_WINDOWS_MILESTONE_INITIAL),
            nt_process_ui_languages: Spinlock::new((0x8, alloc::vec![b'e' as u16, b'n' as u16, b'-' as u16, b'U' as u16, b'S' as u16, 0, 0])),
            nt_system_lcid: AtomicU32::new(0), nt_user_lcid: AtomicU32::new(0), nt_user_ui_language: AtomicU32::new(0),
            timer_create_restore_ids: AtomicBool::new(false),
            session_leader: AtomicBool::new(false),
            is_child_subreaper: AtomicBool::new(false),
            exec_update: crate::rwsem::RwSem::new(()),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            exec_wait: crate::live::WaitList::new(),
            state: Spinlock::new(ThreadGroupState { live: 1, pending_leader: None }),
            nt_sched: Spinlock::new(crate::nt::NtProcessState::new()),
            group_exit_code: AtomicI32::new(GROUP_EXIT_UNSET),
            nt_exit_code: crate::nt_exit::ProcessExitCode::new(),
            nt_process_done: crate::nt_termination::NtCompletion::new(),
            nt_process_object: crate::nt_object::CanonicalObject::new(),
            group_stop_count: AtomicU32::new(0),
            stop_stopped: AtomicBool::new(false),
            shared_pending: AtomicU64::new(0),
            shared_sigqueue: crate::sigqueue::new_queues(),
            signalfd_poll: alloc::sync::Arc::new(vfs::PollSubscribers::new()),
            ctty: Spinlock::new(None),
            tty_old_pgrp: Spinlock::new(None),
            prev_cputime: crate::cpustat::PreviousCpuTime::new(),
            user_ns: AtomicU64::new(0),
            system_ns: AtomicU64::new(0),
            sched_runtime_ns: AtomicU64::new(0),
            child_acct: child_acct::ChildAcct::new(),
            group_acct: group_acct::GroupAcct::new(),
        }
    }
    /// Access this process's native object table. # C: O(1)
    pub fn nt_handles(&self) -> &crate::nt_object::NtHandleTable { &self.nt_handles }
    pub(crate) fn with_nt_sched<R>(&self,
        f: impl FnOnce(&mut crate::nt::NtProcessState) -> R) -> R {
        f(&mut self.nt_sched.lock())
    }
    pub fn nt_sched_config(&self) -> crate::nt::NtProcessSchedConfig {
        self.nt_sched.lock().config
    }
    pub(crate) fn register_nt_sched_member(&self, task: &Arc<Task>) {
        self.nt_sched.lock().register(task);
    }
    /// Return the runtime-owned PE catalog for this NT process, if installed.
    /// # C: O(1)
    pub fn nt_module_catalog(&self) -> Option<Arc<pe::catalog::ModuleCatalog>> {
        self.nt_module_catalog.lock().as_ref().map(|store| Arc::new(store.lock().clone()))
    }
    /// Return the process-owned mutable PE catalog for loader publication. # C: O(1)
    pub fn nt_module_store(&self) -> Option<Arc<Spinlock<pe::catalog::ModuleCatalog, TaskListClass>>> {
        self.nt_module_catalog.lock().clone()
    }
    /// Install the runtime-owned PE catalog used by later child images. # C: O(1)
    pub fn set_nt_module_catalog(&self, catalog: Arc<pe::catalog::ModuleCatalog>) {
        *self.nt_module_catalog.lock() = Some(Arc::new(Spinlock::new((*catalog).clone())));
    }
    /// Return the process's Wine ELF module search order. # C: O(1)
    pub fn nt_unixlib_search(&self) -> Option<Arc<elf::UnixlibSearch>> { self.nt_unixlib_search.lock().clone() }
    /// Install or clear the search order used by later native loader calls. # C: O(1)
    pub fn set_nt_unixlib_search(&self, search: Option<Arc<elf::UnixlibSearch>>) { *self.nt_unixlib_search.lock() = search; }
    /// Return the immutable bootstrap admitted for this NT process. # C: O(1)
    pub fn nt_bootstrap(&self) -> Option<Arc<crate::nt_bootstrap::NtBootstrap>> { self.nt_bootstrap.lock().clone() }
    /// Install or clear the bootstrap used by later NT children. # C: O(1)
    pub fn set_nt_bootstrap(&self, bootstrap: Option<Arc<crate::nt_bootstrap::NtBootstrap>>) { *self.nt_bootstrap.lock() = bootstrap; }
    /// Return this process's registry connection. # C: O(1)
    pub fn nt_registry_endpoint(&self) -> Option<Arc<crate::nt_object::NtRegistryEndpoint>> { self.nt_registry_endpoint.lock().clone() }
    /// Install or clear the endpoint admitted for this NT process. The pin on
    /// the open file outlives the launcher's descriptor table. # C: O(1)
    pub fn set_nt_registry_endpoint(&self, endpoint: Option<Arc<crate::nt_object::NtRegistryEndpoint>>) {
        *self.nt_registry_endpoint.lock() = endpoint;
    }
    /// The process' `signalfd` readiness source, handed to every thread's
    /// `SignalPending` so both pending sets raise edges on one list. # C: O(1)
    pub fn signalfd_poll(&self) -> alloc::sync::Arc<vfs::PollSubscribers> {
        alloc::sync::Arc::clone(&self.signalfd_poll)
    }
    /// Accumulated resource use of every child this process reaped. # C: O(1)
    pub fn child_acct(&self) -> &child_acct::ChildAcct { &self.child_acct }
    /// This process's own fault / block-I/O / context-switch counters,
    /// covering live and already-exited threads alike. # C: O(1)
    pub fn group_acct(&self) -> &group_acct::GroupAcct { &self.group_acct }
    /// Linux `task_pgrp()`: the canonical PID identity naming this process
    /// group. The strong reference keeps every namespace number alive after
    /// the group leader exits. # C: O(1)
    pub fn pgrp(&self) -> Arc<PidIdentity> { Arc::clone(&self.pgrp.lock()) }
    /// Linux `change_pid(..., PIDTYPE_PGID, pgrp)`. # C: O(1)
    pub fn set_pgrp(&self, pgrp: Arc<PidIdentity>) { *self.pgrp.lock() = pgrp; }
    /// Linux `task_session()`: the canonical PID identity naming this
    /// session. # C: O(1)
    pub fn session(&self) -> Arc<PidIdentity> { Arc::clone(&self.session.lock()) }
    /// Linux `change_pid(..., PIDTYPE_SID, session)`. # C: O(1)
    pub fn set_session(&self, session: Arc<PidIdentity>) { *self.session.lock() = session; }
    /// Linux `signal_struct::leader`. # C: O(1)
    pub fn is_session_leader(&self) -> bool { self.session_leader.load(Ordering::Acquire) }
    /// Latch session leadership; `false` when it was already latched, which is
    /// `setsid(2)`'s EPERM. # C: O(1)
    pub fn claim_session_leader(&self) -> bool {
        !self.session_leader.swap(true, Ordering::AcqRel)
    }
    /// The group leader's `Task`, straight off the group's own PID identity —
    /// O(1), no registry lock and no scan. # C: O(1)
    pub fn leader_task(&self) -> Option<Arc<Task>> { self.leader.task() }
    /// Linux `task_tgid()`: the group's pinned pid identity, which outlives the
    /// leader `Task` and is what a peer-credential snapshot must retain to name
    /// the process after its numeric pid is recycled. # C: O(1)
    pub fn leader_pid(&self) -> Arc<PidIdentity> { self.leader.clone() }
    /// `prctl(PR_GET_CHILD_SUBREAPER)`. # C: O(1)
    pub fn is_child_subreaper(&self) -> bool { self.is_child_subreaper.load(Ordering::Acquire) }
    /// `prctl(PR_SET_CHILD_SUBREAPER, arg2)` — Linux
    /// `me->signal->is_child_subreaper = !!arg2`. # C: O(1)
    pub fn set_child_subreaper(&self, on: bool) {
        self.is_child_subreaper.store(on, Ordering::Release);
    }
    /// The process's controlling terminal (Linux `signal_struct::tty`).
    /// # C: O(1); # Lk: TaskList
    pub fn ctty(&self) -> Option<vfs::InodeRef> { self.ctty.lock().clone() }
    /// Inode number of the controlling terminal, without cloning the
    /// reference — the shape every "do I own THIS tty?" test wants.
    /// # C: O(1); # Lk: TaskList
    pub fn ctty_ino(&self) -> Option<u64> { self.ctty.lock().as_ref().map(|i| i.ino()) }
    /// Install or drop the process's controlling terminal. The displaced
    /// reference is released AFTER the lock, so an inode teardown never runs
    /// underneath it. # C: O(1); # Lk: TaskList
    pub fn set_ctty(&self, tty: Option<vfs::InodeRef>) {
        let previous = core::mem::replace(&mut *self.ctty.lock(), tty);
        drop(previous);
    }
    /// The foreground group saved when this session's terminal was hung up
    /// under it (Linux `signal_struct::tty_old_pgrp`), 0 when none.
    /// # C: O(1)
    pub fn tty_old_pgrp(&self) -> Option<Arc<PidIdentity>> {
        self.tty_old_pgrp.lock().as_ref().map(Arc::clone)
    }
    /// Record (or, with 0, forget) the saved foreground group. # C: O(1)
    pub fn set_tty_old_pgrp(&self, pgrp: Option<Arc<PidIdentity>>) {
        *self.tty_old_pgrp.lock() = pgrp;
    }
    /// Commit one fully initialized clone-thread member. # C: O(1)
    pub fn commit_member(&self) {
        self.state.lock().live += 1;
    }
    /// Try Linux `signal_struct::exec_update_lock` for writing. Landlock TSYNC
    /// restarts on contention; execve likewise retries before crossing its
    /// point of no return. The guard makes every later error path release it.
    /// # C: O(1)
    pub fn try_exec_update(&self) -> Option<crate::rwsem::RwSemWriteGuard<'_, ()>> {
        self.exec_update.try_write()
    }
    /// Non-blocking read side used by CLONE_THREAD publication. # C: O(1)
    pub fn try_exec_update_read(&self) -> Option<crate::rwsem::RwSemReadGuard<'_, ()>> {
        self.exec_update.try_read()
    }
    /// Take Linux `signal_struct::exec_update_lock` for READING
    /// (`down_read_killable`). Every caller that checks this process'
    /// credentials and then acts on the result — `pidfd_getfd`'s
    /// `ptrace_may_access` followed by the fd fetch — must hold this across
    /// both halves, or a concurrent `execve` can raise privileges (or drop
    /// dumpability) between the judgement and the act.
    ///
    /// # SAFETY: process context only, holding no spinlock — this sleeps while
    /// an `execve` on the target owns the write side.
    /// # C: O(1) uncontended
    /// # Sleeps: yes, while the target is mid-execve
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn exec_update_read(&self) -> crate::rwsem::RwSemReadGuard<'_, ()> {
        // SAFETY: forwarded contract — the caller guarantees process context with no spinlock held.
        unsafe { self.exec_update.read() }
    }
    /// Whether exactly one live task remains in this thread group. # C: O(1)
    pub fn is_single_member(&self) -> bool { self.state.lock().live == 1 }
    /// Live members not yet retired by [`Self::finish_exit`]. A task inside
    /// its own `do_exit` still counts itself, so `1` there means "I am the
    /// last"; after retirement `0` is Linux's `thread_group_empty`.
    /// # C: O(1)
    pub fn live_count(&self) -> u32 { self.state.lock().live }
    /// Join the group stop in progress, initiating it when this is the first
    /// thread to arrive.
    ///
    /// The rule itself is the ungated `jobctl::participate_group_stop`; this
    /// method only owns the counter's storage and its seeding — the first
    /// thread to arrive sizes the stop by the group's live membership.
    /// # C: O(1)
    pub fn join_group_stop(&self, jobctl: u64) -> crate::jobctl::GroupStopStep {
        let count = match self.group_stop_count.load(Ordering::Acquire) {
            0 => { let n = self.live_count().max(1); self.group_stop_count.store(n, Ordering::Release); n }
            n => n,
        };
        let step = crate::jobctl::participate_group_stop(
            jobctl, count, self.stop_stopped.load(Ordering::Acquire));
        self.group_stop_count.store(step.count, Ordering::Release);
        // `signal_set_stop_flags(sig, SIGNAL_STOP_STOPPED)` — latched by the
        // thread that completes the stop, so a later joiner reports nothing.
        if step.completed { self.stop_stopped.store(true, Ordering::Release); }
        step
    }
    /// A SIGCONT (or a group exit) ends the stop: the tally restarts and the
    /// `SIGNAL_STOP_STOPPED` latch drops, so the next `^Z` is a fresh group
    /// stop that reports again. # C: O(1)
    pub fn end_group_stop(&self) {
        self.group_stop_count.store(0, Ordering::Release);
        self.stop_stopped.store(false, Ordering::Release);
    }
    /// Threads of this process that still owe the group stop a stop. # C: O(1)
    pub fn group_stop_count(&self) -> u32 { self.group_stop_count.load(Ordering::Acquire) }
    /// Linux `wait_task_zombie`'s `(signal->flags & SIGNAL_GROUP_EXIT) ?
    /// signal->group_exit_code : ...` guard. # C: O(1)
    pub fn group_exit_status(&self) -> Option<i32> {
        match self.group_exit_code.load(Ordering::Acquire) {
            GROUP_EXIT_UNSET => None,
            status           => Some(status),
        }
    }
    /// Linux `do_group_exit`: latch `group_exit_code` + `SIGNAL_GROUP_EXIT`,
    /// and report whether THIS caller won the latch and therefore owes
    /// `zap_other_threads`. A loser inherits the winner's status — which is
    /// what makes `exit_group(N)` from a non-leader report `N` for the whole
    /// process instead of the SIGKILL that felled the leader.
    /// # C: O(1)
    pub fn group_exit(&self, requested: i32) -> crate::exit::group::GroupExit {
        match self.group_exit_code.compare_exchange(
            GROUP_EXIT_UNSET, requested, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_)      => crate::exit::group::arbitrate(None, requested),
            Err(winner) => crate::exit::group::arbitrate(Some(winner), requested),
        }
    }
    /// Linux `synchronize_group_exit`: the LAST thread of a group publishes
    /// its own status when nothing latched one first, so a plain `exit(2)` by
    /// the final thread still reaches the parent through `group_exit_code`.
    /// A non-final thread's plain `exit(2)` latches nothing — its group
    /// survives it.
    /// # C: O(1)
    pub fn latch_final_exit(&self, status: i32) {
        if crate::exit::group::final_thread_latch(
            self.group_exit_status(), self.is_single_member(), status).is_none() { return; }
        let _ = self.group_exit_code.compare_exchange(
            GROUP_EXIT_UNSET, status, Ordering::AcqRel, Ordering::Acquire);
    }
    /// `zap_pid_ns_processes`' closing `current->signal->group_exit_code =
    /// pid_ns->reboot` — a PLAIN store, not
    /// a latch: it deliberately overwrites the SIGKILL status the namespace
    /// teardown already published, so the supervisor outside sees the reboot
    /// request instead of the kill that carried it out.
    /// # C: O(1)
    pub fn force_group_exit_code(&self, status: i32) {
        self.group_exit_code.store(status, Ordering::Release);
    }
    /// Charge aggregate process CPU time from the per-CPU accounting tick.
    /// # C: O(1)
    /// # Ctx: timer IRQ
    pub fn charge_cpu(&self, user: bool, delta_ns: u64) {
        if user { self.user_ns.fetch_add(delta_ns, Ordering::Relaxed); }
        else { self.system_ns.fetch_add(delta_ns, Ordering::Relaxed); }
    }
    /// Aggregate process CPU time without walking the thread registry. # C: O(1)
    pub fn cpu_sample(&self) -> (u64, u64) {
        (self.user_ns.load(Ordering::Acquire), self.system_ns.load(Ordering::Acquire))
    }
    /// Charge scheduler runtime from a member leaving a CPU. Every class that
    /// charges the per-task total charges this in the same breath, so the two
    /// cannot drift.
    /// # C: O(1)
    pub fn charge_sched_runtime(&self, delta_ns: u64) {
        self.sched_runtime_ns.fetch_add(delta_ns, Ordering::Relaxed);
    }
    /// Process-wide scheduler runtime — what `CLOCK_PROCESS_CPUTIME_ID`
    /// samples. # C: O(1)
    pub fn sched_runtime_sample(&self) -> u64 { self.sched_runtime_ns.load(Ordering::Acquire) }
}
