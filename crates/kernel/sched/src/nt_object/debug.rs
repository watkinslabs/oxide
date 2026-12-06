//! NT debug objects: the event queue a debugger reads, and the link from
//! each debugged process to its debug object.
//!
//! A debugged process's state changes (thread and process creation and
//! exit, image loads and unloads, exceptions) are queued on its debug
//! object as events; queuing one suspends the process. A debugger takes the
//! oldest event whose process has no event outstanding, and continuing that
//! event resumes the process. The process suspension itself is the caller's
//! (`Effects`), performed after the debug lock is released.
//!
//! Lock: `DEBUG` (`NtDebugTree`) serializes every queue and every process
//! link; event and object signals are raised after it is released.

use alloc::{sync::{Arc, Weak}, vec::Vec};
use sync::{NtDebugTree, Spinlock, TaskList as TaskListClass};
use super::NtEvent;
use crate::{thread_group::ThreadGroup, Task};

/// `DBG_*` continuation statuses.
pub const DBG_EXCEPTION_HANDLED: u32 = 0x0001_0001;
pub const DBG_CONTINUE: u32 = 0x0001_0002;
pub const DBG_REPLY_LATER: u32 = 0x4001_0001;
pub const DBG_EXCEPTION_NOT_HANDLED: u32 = 0x8001_0001;
/// `DEBUG_KILL_ON_CLOSE`: closing the object kills its debuggees.
pub const DEBUG_KILL_ON_CLOSE: u32 = 0x1;
/// `DBG_STATE` codes.
pub const DBG_IDLE: u32 = 0;
pub const DBG_REPLY_PENDING: u32 = 1;

static DEBUG: Spinlock<(), NtDebugTree> = Spinlock::new(());

/// What one event reports (`DBG_STATE` and its record).
#[derive(Clone)]
pub enum DebugData {
    CreateThread { start: u64 },
    CreateProcess { base: u64, start: u64, debug_offset: u32, debug_size: u32, file: Option<vfs::FileRef> },
    ExitThread { code: u32 },
    ExitProcess { code: u32 },
    Exception { first: bool, code: u32, flags: u32, record: u64, address: u64, params: Vec<u64> },
    LoadDll { base: u64, debug_offset: u32, debug_size: u32, name: u64, file: Option<vfs::FileRef> },
    UnloadDll { base: u64 },
}

impl DebugData {
    /// The `DBG_STATE` this event reports. An exception reports itself as
    /// an exception state change. # C: O(1)
    pub const fn state(&self) -> u32 {
        match self {
            Self::CreateThread { .. } => 2, Self::CreateProcess { .. } => 3, Self::ExitThread { .. } => 4,
            Self::ExitProcess { .. } => 5, Self::Exception { .. } => 6, Self::LoadDll { .. } => 9, Self::UnloadDll { .. } => 10,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum State { Queued, Sent, Continued,
    /// Held by `DBG_REPLY_LATER` until its suspended sender is resumed.
    Delayed }

/// One queued state change.
pub struct NtDebugEvent {
    sender: Arc<Task>,
    data: DebugData,
    state: Spinlock<(State, u32), TaskListClass>,
    /// Raised when the event is continued.
    sync: Arc<NtEvent>,
    /// The thread that sent an exception waits here for its continuation.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    waiters: crate::live::WaitList,
}

impl NtDebugEvent {
    /// The thread that sent the event. # C: O(1)
    pub fn sender(&self) -> &Arc<Task> { &self.sender }
    /// What the event reports. # C: O(1)
    pub fn data(&self) -> &DebugData { &self.data }
    /// The signal raised once the event is continued. # C: O(1)
    pub fn sync(&self) -> Arc<NtEvent> { Arc::clone(&self.sync) }
    /// Where the sender of an exception waits for the continuation. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn waiters(&self) -> &crate::live::WaitList { &self.waiters }
    /// The continuation status, once continued. # C: O(1)
    pub fn continued(&self) -> Option<u32> {
        let (state, status) = *self.state.lock();
        (state == State::Continued).then_some(status)
    }
}

/// One debug object: its flags and its queue.
pub struct NtDebugObject {
    flags: core::sync::atomic::AtomicU32,
    queue: Spinlock<Vec<Arc<NtDebugEvent>>, TaskListClass>,
    /// Signalled while an event can be taken.
    sync: Arc<NtEvent>,
    /// The object handles name, for a query that hands one out.
    owner: Spinlock<Weak<super::NtObject>, TaskListClass>,
}

/// A process's link to its debug object; a process debugs its children
/// unless told otherwise.
pub struct DebugLink {
    object: Option<Arc<NtDebugObject>>,
    /// A process this one creates is debugged by the same object.
    children: bool,
    /// The event of this process a debugger has taken and not continued.
    outstanding: Option<Weak<NtDebugEvent>>,
}

impl Default for DebugLink {
    fn default() -> Self { Self { object: None, children: true, outstanding: None } }
}

/// What a debug operation leaves for its caller to do once the debug lock
/// is released: suspend or resume a process (by one level each), signal.
#[derive(Default)]
pub struct Effects {
    pub suspend: Vec<Arc<ThreadGroup>>,
    pub resume: Vec<Arc<ThreadGroup>>,
    pub kill: Vec<Arc<ThreadGroup>>,
    signals: Vec<Arc<NtEvent>>,
    resets: Vec<Arc<NtEvent>>,
    continued: Vec<Arc<NtDebugEvent>>,
}

/// `STATUS_DEBUGGER_INACTIVE`: the exit code of a debuggee killed by its
/// debug object's close.
pub const STATUS_DEBUGGER_INACTIVE: u32 = 0xc000_0354;

impl Effects {
    /// Raise and lower the signals the operation decided. # C: O(signals)
    pub fn signal(&mut self) {
        for event in self.resets.drain(..) { event.reset(); }
        for event in self.signals.drain(..) { event.set(); }
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        for event in self.continued.drain(..) { event.waiters.wake_all(); }
    }

    /// Everything the operation left: kills, then suspensions and
    /// resumptions, then signals. Called with no debug lock held.
    /// # C: O(N_tasks)
    pub fn apply(mut self) {
        for group in self.kill.drain(..) { crate::nt_exit::kill_process(&group, STATUS_DEBUGGER_INACTIVE); }
        #[cfg(any(target_os = "oxide-kernel", feature = "hosted", test))]
        for (groups, suspend) in [(&self.suspend, true), (&self.resume, false)] {
            for group in groups.iter() {
                if let Some(leader) = group.leader_task() { crate::live::nt_suspend::suspend_process(leader.tgid.load(core::sync::atomic::Ordering::Acquire), suspend); }
            }
        }
        self.signal();
    }
}

/// The processes `object` debugs. # C: O(N_tasks)
pub fn debuggees(object: &Arc<NtDebugObject>) -> Vec<Arc<ThreadGroup>> {
    let mut out: Vec<Arc<ThreadGroup>> = Vec::new();
    for task in crate::registry::snapshot() {
        let group = &task.thread_group;
        if out.iter().any(|seen| Arc::ptr_eq(seen, group)) { continue; }
        if debug_object(group).is_some_and(|ours| Arc::ptr_eq(&ours, object)) { out.push(Arc::clone(group)); }
    }
    out
}

/// The last handle to `object` closed. # C: O(N_tasks + queue)
pub fn close(object: &Arc<NtDebugObject>) {
    let mut effects = Effects::default();
    object.last_handle_closed(&debuggees(object), &mut effects);
    effects.apply();
}

/// One event a debugger took: its event and the ids it names.
pub struct Taken { pub event: Arc<NtDebugEvent>, pub pid: u32, pub tid: u32 }

/// What a wait for a debug event finds.
pub enum WaitResult { Event(Taken), Idle, ReplyPending }

/// Why a debug operation was refused.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DebugError { AccessDenied, InvalidParameter }

fn outstanding(group: &ThreadGroup) -> bool { group.nt_debug.lock().outstanding.as_ref().is_some_and(|event| event.strong_count() != 0) }

impl NtDebugObject {
    /// A debug object with `flags`. # C: O(1)
    pub fn new(flags: u32) -> Arc<Self> {
        Arc::new(Self { flags: core::sync::atomic::AtomicU32::new(flags), queue: Spinlock::new(Vec::new()), sync: NtEvent::new_shared(true, false),
            owner: Spinlock::new(Weak::new()) })
    }
    /// The object handles to this debug object name, while one lives. # C: O(1)
    pub fn object(&self) -> Option<Arc<super::NtObject>> { self.owner.lock().upgrade() }
    pub(super) fn set_object(&self, object: &Arc<super::NtObject>) { *self.owner.lock() = Arc::downgrade(object); }
    /// The signal waits on this object observe. # C: O(1)
    pub fn sync(&self) -> Arc<NtEvent> { Arc::clone(&self.sync) }
    /// `DEBUG_*` flags. # C: O(1)
    pub fn flags(&self) -> u32 { self.flags.load(core::sync::atomic::Ordering::Acquire) }
    /// Replace the flags. # C: O(1)
    pub fn set_flags(&self, flags: u32) { self.flags.store(flags, core::sync::atomic::Ordering::Release); }

    fn find_to_send(&self) -> Option<Arc<NtDebugEvent>> {
        self.queue.lock().iter().find(|event| event.state.lock().0 == State::Queued && !outstanding(&event.sender.thread_group)).cloned()
    }

    /// Take the next event a debugger may handle: the oldest queued one whose
    /// process has none outstanding. With none, idle when the queue is empty
    /// and reply-pending otherwise. # C: O(queue)
    pub fn wait(&self, effects: &mut Effects) -> WaitResult {
        let _tree = DEBUG.lock();
        let Some(event) = self.find_to_send() else {
            return if self.queue.lock().is_empty() { WaitResult::Idle } else { WaitResult::ReplyPending };
        };
        event.state.lock().0 = State::Sent;
        effects.resets.push(Arc::clone(&event.sync));
        event.sender.thread_group.nt_debug.lock().outstanding = Some(Arc::downgrade(&event));
        if self.find_to_send().is_none() { effects.resets.push(Arc::clone(&self.sync)); }
        // AppClientId is the sender's NT client id (`31f§4`).
        let pid = crate::nt_cid::process_id(&event.sender.thread_group);
        WaitResult::Event(Taken { tid: crate::nt_cid::assign_thread(&event.sender), pid, event })
    }

    /// Continue the event `thread` of `group` has outstanding with `status`,
    /// resuming the process. `DBG_REPLY_LATER` holds every event of a thread
    /// suspended by its own depth until that thread is resumed (one process
    /// level resumed per event held), and otherwise puts the sent one back
    /// for a later wait. # C: O(queue)
    pub fn continue_event(&self, group: &Arc<ThreadGroup>, thread: &Task, status: u32, effects: &mut Effects) -> Result<(), DebugError> {
        if !matches!(status, DBG_EXCEPTION_HANDLED | DBG_CONTINUE | DBG_REPLY_LATER | DBG_EXCEPTION_NOT_HANDLED) { return Err(DebugError::InvalidParameter); }
        let _tree = DEBUG.lock();
        let ours = group.nt_debug.lock().object.as_ref().is_some_and(|object| core::ptr::eq(Arc::as_ptr(object), self));
        if !ours || !Arc::ptr_eq(&thread.thread_group, group) { return Err(DebugError::AccessDenied); }
        let mut queue = self.queue.lock();
        if status == DBG_REPLY_LATER && thread.nt_own_suspend_count() != 0 {
            for event in queue.iter().filter(|event| core::ptr::eq(Arc::as_ptr(&event.sender), thread)) {
                event.state.lock().0 = State::Delayed;
                effects.resets.push(Arc::clone(&event.sync));
                let mut link = group.nt_debug.lock();
                if link.outstanding.as_ref().is_some_and(|outstanding| core::ptr::eq(outstanding.as_ptr(), Arc::as_ptr(event))) { link.outstanding = None; }
                drop(link);
                effects.resume.push(Arc::clone(group));
            }
            if queue.iter().any(|event| event.state.lock().0 == State::Queued) { effects.signals.push(Arc::clone(&self.sync)); }
            return Ok(());
        }
        let Some(index) = queue.iter().position(|event| core::ptr::eq(Arc::as_ptr(&event.sender), thread) && event.state.lock().0 == State::Sent) else {
            return if status == DBG_REPLY_LATER { Ok(()) } else { Err(DebugError::AccessDenied) };
        };
        group.nt_debug.lock().outstanding = None;
        if status == DBG_REPLY_LATER {
            queue[index].state.lock().0 = State::Queued;
            effects.resets.push(Arc::clone(&queue[index].sync));
            effects.signals.push(Arc::clone(&self.sync));
            return Ok(());
        }
        let event = queue.remove(index);
        *event.state.lock() = (State::Continued, status);
        effects.signals.push(Arc::clone(&event.sync));
        effects.continued.push(Arc::clone(&event));
        effects.resume.push(Arc::clone(group));
        if queue.iter().any(|event| event.state.lock().0 == State::Queued) { effects.signals.push(Arc::clone(&self.sync)); }
        Ok(())
    }

    /// The object's last handle closed: every debuggee is detached, killed
    /// first under `DEBUG_KILL_ON_CLOSE`. # C: O(N_processes + queue)
    pub fn last_handle_closed(self: &Arc<Self>, debuggees: &[Arc<ThreadGroup>], effects: &mut Effects) {
        let kill = self.flags() & DEBUG_KILL_ON_CLOSE != 0;
        for group in debuggees {
            if kill { effects.kill.push(Arc::clone(group)); }
            let _ = detach(group, self, effects);
        }
    }
}

/// `thread`'s own suspension ended: each of its events `DBG_REPLY_LATER`
/// held is queued again, suspending its process one level per event.
/// # C: O(queue + N_tasks)
pub fn resume_delayed_debug_events(thread: &Arc<Task>) {
    let Some(object) = debug_object(&thread.thread_group) else { return };
    let mut effects = Effects::default();
    {
        let _tree = DEBUG.lock();
        for event in object.queue.lock().iter().filter(|event| Arc::ptr_eq(&event.sender, thread)) {
            let mut state = event.state.lock();
            if state.0 != State::Delayed { continue; }
            state.0 = State::Queued;
            effects.resets.push(Arc::clone(&event.sync));
            effects.suspend.push(Arc::clone(&thread.thread_group));
        }
        if !effects.suspend.is_empty() && !outstanding(&thread.thread_group) { effects.signals.push(Arc::clone(&object.sync)); }
    }
    effects.apply();
}

/// The debug object `group` is debugged by. # C: O(1)
pub fn debug_object(group: &ThreadGroup) -> Option<Arc<NtDebugObject>> { group.nt_debug.lock().object.clone() }

/// Whether a process `group` creates inherits its debug object. # C: O(1)
pub fn debugs_children(group: &ThreadGroup) -> bool { group.nt_debug.lock().children }

/// Set whether `group`'s children inherit its debug object. # C: O(1)
pub fn set_debug_children(group: &ThreadGroup, children: bool) { group.nt_debug.lock().children = children; }

/// Debug a new process: `explicit` (its children too unless `no_inherit`),
/// else its creator's object when the creator debugs its children.
/// # C: O(1)
pub fn place_new_process(child: &ThreadGroup, creator: &ThreadGroup, explicit: Option<Arc<NtDebugObject>>, no_inherit: bool) {
    let _tree = DEBUG.lock();
    let (object, children) = match explicit {
        Some(object) => (Some(object), !no_inherit),
        None => { let link = creator.nt_debug.lock(); if link.children { (link.object.clone(), true) } else { (None, true) } }
    };
    let mut link = child.nt_debug.lock();
    link.object = object;
    link.children = children;
}

/// Attach a running process to `object`: refused when it is debugged
/// already. The caller queues the startup events. # C: O(1)
pub fn attach(group: &ThreadGroup, object: &Arc<NtDebugObject>) -> Result<(), DebugError> {
    let _tree = DEBUG.lock();
    let mut link = group.nt_debug.lock();
    if link.object.is_some() { return Err(DebugError::AccessDenied); }
    link.object = Some(Arc::clone(object));
    link.children = false;
    Ok(())
}

/// Detach `group` from `object`: every event it queued is continued and
/// its process resumed once per event. Refused unless `object` debugs it.
/// # C: O(queue)
pub fn detach(group: &Arc<ThreadGroup>, object: &Arc<NtDebugObject>, effects: &mut Effects) -> Result<(), DebugError> {
    let _tree = DEBUG.lock();
    let mut link = group.nt_debug.lock();
    if !link.object.as_ref().is_some_and(|ours| Arc::ptr_eq(ours, object)) { return Err(DebugError::AccessDenied); }
    link.object = None;
    link.outstanding = None;
    drop(link);
    let mut queue = object.queue.lock();
    queue.retain(|event| {
        if !Arc::ptr_eq(&event.sender.thread_group, group) { return true; }
        *event.state.lock() = (State::Continued, DBG_CONTINUE);
        effects.signals.push(Arc::clone(&event.sync));
        effects.continued.push(Arc::clone(event));
        effects.resume.push(Arc::clone(group));
        false
    });
    Ok(())
}

/// Queue `data` from `sender` on its process's debug object, suspending the
/// process; `None` when the process is not debugged. # C: O(1)
pub fn generate(sender: &Arc<Task>, data: DebugData, effects: &mut Effects) -> Option<Arc<NtDebugEvent>> {
    let _tree = DEBUG.lock();
    let group = &sender.thread_group;
    let object = group.nt_debug.lock().object.clone()?;
    let event = Arc::new(NtDebugEvent { sender: Arc::clone(sender), data, state: Spinlock::new((State::Queued, 0)), sync: NtEvent::new_shared(true, false),
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] waiters: crate::live::WaitList::new() });
    object.queue.lock().push(Arc::clone(&event));
    if !outstanding(group) { effects.signals.push(object.sync()); }
    effects.suspend.push(Arc::clone(group));
    Some(event)
}

#[cfg(test)]
#[path = "debug/tests.rs"]
mod tests;
