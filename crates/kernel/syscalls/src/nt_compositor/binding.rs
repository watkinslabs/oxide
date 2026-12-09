use alloc::{sync::Arc, vec::Vec};
use sched::thread_group::ThreadGroup;
use sync::{Spinlock, TaskList};
use syscall::nt_compositor::{Monitor, Opcode, Record};
use ipc::win32_window::kbd_layout::Layouts as KbdLayouts;
use super::{Completion, Queue, TransportError};

const HANDSHAKE_NS: u64 = 5_000_000_000;
const MAX_BINDINGS: usize = 128;
const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INSUFFICIENT_RESOURCES: u64 = 0xc000_009a;
const STATUS_IO_TIMEOUT: u64 = 0xc000_00b5;
const STATUS_PIPE_DISCONNECTED: u64 = 0xc000_00b0;

/// Called without transport/socket/GUI locks. Canonical GUI owner validates HWND and delivers the event.
pub type EventHandler = fn(&Source<'_>, &Record) -> bool;
static HANDLER: Spinlock<Option<EventHandler>, TaskList> = Spinlock::new(None);
static BINDINGS: super::membership::Registry<Binding> = super::membership::Registry::new();

/// `layouts` are the display's keyboard layouts (`keyboard_layouts`), absent
/// until its keymap record arrives.
pub(super) struct State { pub queue: Queue, pub monitors: Vec<Monitor>, pub incoming: u64, pub layouts: Option<KbdLayouts> }
pub(super) struct Binding {
    pub capability: super::capability::Capability,
    pub state: Spinlock<State, TaskList>,
    pub wait: sched::live::WaitList,
}
impl core::ops::Deref for Binding {
    type Target = super::capability::Capability;
    fn deref(&self) -> &Self::Target { &self.capability }
}

impl super::membership::Connection for Binding {
    fn owner(&self) -> Option<Arc<ThreadGroup>> { self.group.upgrade() }
    fn belongs_to(&self, group: &Arc<ThreadGroup>) -> bool { self.capability.belongs_to(group) }
}

impl Binding {
    /// Desktop membership alone ends a connection (`membership::Registry::detach`). # C: O(1)
    pub(super) fn live(&self) -> bool { !self.state.lock().queue.is_dead() }
    pub(super) fn cancel(&self) {
        let old = {
            let mut state = self.state.lock();
            let old = core::mem::replace(&mut state.queue, Queue::new());
            state.queue.close(); state.monitors.clear(); state.layouts = None; old
        };
        drop(old);
        // Owned capability teardown must wake both workers even if the task's
        // credentials changed since binding. Protocol shutdown has no new admission.
        self.capability.shutdown();
        self.wait.wake_all();
    }
}

/// The connection serving `group`'s desktop (`membership::Registry::serving`).
fn lookup(group: &Arc<ThreadGroup>) -> Result<Arc<Binding>, TransportError> { BINDINGS.serving(group) }

/// The connection an inbound record arrived on, as the GUI owner sees it.
pub struct Source<'a> { binding: &'a Arc<Binding> }
impl Source<'_> {
    /// The binder, while its group exists. # C: O(1)
    pub fn owner(&self) -> Option<Arc<ThreadGroup>> { self.binding.group.upgrade() }
    /// Whether this connection is the one serving `group`. # C: O(bindings)
    pub fn serves(&self, group: &Arc<ThreadGroup>) -> bool { lookup(group).is_ok_and(|b| Arc::ptr_eq(&b, self.binding)) }
    /// The keyboard layouts of this connection's display. # C: O(N_layouts)
    pub fn keyboard_layouts(&self) -> Option<KbdLayouts> { self.binding.state.lock().layouts.clone() }
}

/// Install the canonical GUI event consumer before binding launchers. # C: O(1)
pub fn set_event_handler(handler: EventHandler) { *HANDLER.lock() = Some(handler); }

pub(super) fn deliver(binding: &Arc<Binding>, record: &Record) -> bool {
    let handler = *HANDLER.lock(); handler.is_some_and(|f| f(&Source { binding }, record))
}

/// Canonical process final exit: detach `group` from its default desktop and
/// end the connections that detach leaves without an attached process.
/// Answers the desktop left, which the desktop close consults (`31fl§6`).
/// # C: O(bindings^2 + queued bytes); # Ctx: process exit, no GUI/transport lock
pub fn disconnect(group: &Arc<ThreadGroup>) -> Option<Arc<sched::nt_object::NtObject>> {
    BINDINGS.detach(group, |binding| { trace(b"retire-detach", Some(group)); binding.cancel() })
}

/// One display-connection lifetime line: which process bound or left it and
/// the desktop object it serves (KI-2013). # C: O(1)
fn trace(event: &'static [u8], group: Option<&Arc<ThreadGroup>>) {
    klog::write_raw(b"[WINDOWS-DISPLAY] ");
    klog::write_raw(event);
    klog::write_raw(b" tgid=");
    klog::write_hex_u64(group.map_or(0, |group| u64::from(sched::nt_cid::process_id(group))));
    klog::write_raw(b" desktop=");
    klog::write_hex_u64(group.and_then(|group| super::membership::desktop_of(group)).map_or(0, |object| Arc::as_ptr(&object) as u64));
    klog::write_raw(b"\n");
}

pub(super) fn retire(binding: &Arc<Binding>) {
    trace(b"retire", binding.group.upgrade().as_ref());
    binding.cancel();
    BINDINGS.remove(binding);
}

/// Pre-PE binding pins the open file description; CLOEXEC cannot remove the pin.
/// Does not close the numeric fd (a concurrent reuse must never close another file).
/// The bounded wait is a liveness backstop, not a service-startup race: the
/// session's display owner waits for its bridge child to report readiness
/// before binding, so the monitor snapshot is already queued when this runs.
/// # C: O(bindings) + bounded handshake wait
/// # Ctx: current process, no GUI/GDI lock; # Sleeps: yes
fn bind_current(fd: u64, address: u64, length: u64) -> Result<(), TransportError> {
    if fd > i32::MAX as u64 || length > syscall::nt_compositor::MAX_DISPLAY_ADDRESS as u64 { return Err(TransportError::Invalid); }
    let mut block = alloc::vec![0u8; length as usize];
    if length != 0 && uaccess::copy_from_user(&mut block, address).is_err() { return Err(TransportError::Invalid); }
    let display = crate::nt_session_desktop::parse_address(&block).ok_or(TransportError::Invalid)?;
    let cur = sched::live::current().ok_or(TransportError::Invalid)?;
    let file = crate::net_common::fd_file(fd).ok_or(TransportError::Unknown)?;
    // The binder is the session's display owner: it joins the session desktop
    // first, so its connection serves every process that desktop holds.
    if !crate::nt_session_desktop::join(&cur) { return Err(TransportError::Invalid); }
    let capability = super::capability::Capability::pin(&cur.thread_group, file)?;
    let binding = Arc::new(Binding { capability, state: Spinlock::new(State { queue: Queue::try_new()?, monitors: Vec::new(), incoming: 0, layouts: None }),
        wait: sched::live::WaitList::new() });
    BINDINGS.insert(binding.clone(), MAX_BINDINGS)?;
    if let Err(error) = super::worker::spawn(&binding) { retire(&binding); return Err(error); }
    let deadline = net::sock_clock::monotonic_ns_safe().saturating_add(HANDSHAKE_NS);
    // SAFETY: bind_current runs in process context with no locks held; wait
    // publishes and rechecks against the reader's monitor/death notification.
    unsafe { sched::live::wait_event_uninterruptible_until(&binding.wait, deadline,
        net::sock_clock::monotonic_ns_safe, || {
            let s = binding.state.lock(); !s.monitors.is_empty() || s.queue.is_dead()
        }); }
    let result = { let state = binding.state.lock();
        if state.queue.is_dead() { Err(TransportError::Disconnected) }
        else if state.monitors.is_empty() { Err(TransportError::Timeout) } else { Ok(()) }
    };
    if result.is_err() { retire(&binding); return result; }
    trace(b"bind", Some(&cur.thread_group));
    // The bound display's address becomes the session desktop's (`31e§6`).
    if let Some(desktop) = super::membership::desktop_of(&cur.thread_group).and_then(|object| object.desktop()) { desktop.publish_display(display); }
    result
}

/// Selector 552: a0 a Linux fd, a1/a2 the display address block
/// (`syscall::nt_compositor::DISPLAY_VARIABLES`); callable by a Linux process. # C: O(bind)
pub fn bind_service(fd: u64, address: u64, length: u64) -> u64 {
    match bind_current(fd, address, length) { Ok(()) => STATUS_SUCCESS,
        Err(TransportError::Unknown) => STATUS_INVALID_HANDLE,
        Err(TransportError::NoMemory | TransportError::Full) => STATUS_INSUFFICIENT_RESOURCES,
        Err(TransportError::Timeout) => STATUS_IO_TIMEOUT,
        Err(TransportError::Disconnected) => STATUS_PIPE_DISCONNECTED,
        Err(_) => STATUS_INVALID_PARAMETER }
}

/// Admit one record through `queue::admit`: a full queue parks the caller on
/// the binding's wait list until the desktop frees room or the connection
/// ends. The wait is killable and untimed, as a display client's blocking
/// wait for a buffer release is: the connection's own liveness bound is the
/// writer's transfer deadline, whose teardown closes the queue and wakes
/// every waiter. Room is freed, and this list woken, by the writer handing a
/// record over, the reader settling one, a completion being consumed and a
/// window's frames being withdrawn.
/// # C: O(payload + bindings) + wait; # Sleeps: yes
/// # Ctx: process, no GUI/GDI/transport lock held
fn admit(binding: &Arc<Binding>, prepared: super::queue::Prepared, awaited: bool) -> Result<u64, TransportError> {
    super::queue::admit(prepared, awaited, |prepared, awaited| {
        let result = binding.state.lock().queue.enqueue_prepared(prepared, awaited);
        if result.is_ok() { binding.wait.wake_all(); } result
    }, |charge| {
        trace_full(awaited, charge);
        // SAFETY: Ctx above: no lock held; every room release and the
        // connection's teardown wake this list, and the condition is rechecked.
        let outcome = unsafe { sched::live::wait_event_killable(&binding.wait, || {
            let s = binding.state.lock(); s.queue.is_dead() || s.queue.has_room(charge) }) };
        if outcome == sched::WaitOutcome::Interrupted { super::queue::Park::Fatal } else { super::queue::Park::Woken }
    })
}

/// One line per admission that found the queue full, so back pressure is
/// observable where it used to drop a frame. Bounded: a desktop that falls
/// behind does so for a burst, and the first lines place it. # C: O(1)
fn trace_full(awaited: bool, charge: usize) {
    use core::sync::atomic::{AtomicU32, Ordering};
    const BUDGET: u32 = 32;
    static SPENT: AtomicU32 = AtomicU32::new(0);
    if SPENT.fetch_add(1, Ordering::Relaxed) >= BUDGET { return; }
    klog::write_raw(if awaited { b"[WINDOWS-DISPLAY-FULL] awaited=1 charge=" } else { b"[WINDOWS-DISPLAY-FULL] awaited=0 charge=" });
    klog::write_hex_u64(charge as u64);
    klog::write_raw(b"\n");
}

/// Only canonical window owners may supply HWND mutations. No window state is
/// retained here. The caller awaits the completion (`wait_completion_current`).
/// # C: O(payload + bindings) + wait; # Sleeps: yes
/// # Ctx: no GUI/GDI/transport lock held
pub fn enqueue(group: &Arc<ThreadGroup>, opcode: Opcode, hwnd: u64, payload: Vec<u8>) -> Result<u64, TransportError> {
    let binding = lookup(group)?;
    admit(&binding, super::queue::Prepared::new(opcode, hwnd, payload)?, true)
}

/// Hand one drawing record to the desktop: nobody waits for its completion,
/// so it reaches the screen with the frames around it instead of stopping its
/// thread until the desktop answers. A full queue still waits for room
/// (`admit`): a surface flush is never dropped.
/// # C: O(payload + bindings) + wait; # Sleeps: on a full queue
/// # Ctx: no GUI/GDI/transport lock held
pub fn submit_current(opcode: Opcode, hwnd: u64, payload: Vec<u8>) -> Result<u64, TransportError> {
    let cur = sched::live::current().ok_or(TransportError::Disconnected)?;
    let binding = lookup(&cur.thread_group)?;
    admit(&binding, super::queue::Prepared::new(opcode, hwnd, payload)?, false)
}
/// Take back the calling process's unsent frames of `hwnd` (`Queue::withdraw_frames`).
/// No display, or none waiting, is `None`. # C: O(bindings + records); # Sleeps: no
pub fn withdraw_frames_current(hwnd: u64) -> Option<syscall::nt_compositor::Damage> {
    let cur = sched::live::current()?;
    let binding = lookup(&cur.thread_group).ok()?;
    let withdrawn = binding.state.lock().queue.withdraw_frames(hwnd);
    // Withdrawn records free room another thread may be waiting for (`admit`).
    if withdrawn.is_some() { binding.wait.wake_all(); }
    withdrawn
}
/// Wait outside GUI/GDI locks. Terminal completion is consumed for controls and frames alike.
/// Timeout invalidates the connection: an abandoned transaction cannot later claim success.
/// # C: O(bindings + records) + bounded wait; # Sleeps: yes
pub fn wait_completion_current(ticket: u64, timeout_ns: u64) -> Result<Completion, TransportError> {
    let cur = sched::live::current().ok_or(TransportError::Disconnected)?;
    let binding = lookup(&cur.thread_group)?;
    let deadline = net::sock_clock::monotonic_ns_safe().saturating_add(timeout_ns.min(HANDSHAKE_NS));
    // SAFETY: caller has released GUI/GDI locks; the reader publishes ACK or
    // disconnect before waking this wait list, and the condition is rechecked.
    unsafe { sched::live::wait_event_uninterruptible_until(&binding.wait, deadline,
        net::sock_clock::monotonic_ns_safe, || binding.state.lock().queue.completion_ready(ticket)); }
    let result = binding.state.lock().queue.take_completion(ticket);
    if result == Ok(Completion::Pending) { retire(&binding); return Err(TransportError::Timeout); }
    // A consumed completion frees its slot for a waiting admission (`admit`).
    if result.is_ok() { binding.wait.wake_all(); }
    result
}
/// Empty/missing/disconnected desktop data is unavailable. # C: O(bindings + monitors)
pub fn monitors(group: &Arc<ThreadGroup>) -> Option<Vec<Monitor>> {
    let binding = lookup(group).ok()?; let state = binding.state.lock();
    if state.queue.is_dead() || state.monitors.is_empty() { None } else { Some(state.monitors.clone()) }
}
/// The keyboard layouts of the display serving `group`'s desktop, absent
/// while it has published no keymap. # C: O(bindings + N_layouts)
fn keyboard_layouts(group: &Arc<ThreadGroup>) -> Option<KbdLayouts> {
    let binding = lookup(group).ok()?; let state = binding.state.lock();
    if state.queue.is_dead() { None } else { state.layouts.clone() }
}
/// # C: O(bindings + N_layouts)
pub fn keyboard_layouts_current() -> Option<KbdLayouts> { keyboard_layouts(&sched::live::current()?.thread_group) }
/// # C: O(bindings + monitors)
pub fn monitors_current() -> Option<Vec<Monitor>> { monitors(&sched::live::current()?.thread_group) }
