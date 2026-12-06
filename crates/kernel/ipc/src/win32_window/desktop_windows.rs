//! One desktop's window state: its window tree with the desktop window as the
//! root, its message-only windows, its queues and its input state.
//!
//! The desktop object owns it; a window created by any thread attached to the
//! desktop joins its tree, so enumeration, search and z-order from one process
//! see every other process's windows on the same desktop. A process reaches
//! it through its own `WindowView`, which runs each request as that process
//! (`process_scope`) and retires the process's slice when dropped.
use alloc::sync::{Arc, Weak};
use sched::thread_group::ThreadGroup;
use core::sync::atomic::{AtomicU64, Ordering};
use sync::{Guard, Spinlock, TaskList as WindowLockClass};
use super::WindowManager;

/// The window state one desktop owns.
pub struct DesktopWindows { state: Spinlock<WindowManager, WindowLockClass> }

impl DesktopWindows {
    /// Window state drawing handles from one block of the system-wide handle
    /// space. # C: O(1)
    pub fn new(block: u32) -> Self { Self::from_state(WindowManager::new_in_block(block)) }

    /// Adopt an already-built window state. # C: O(1)
    pub fn from_state(state: WindowManager) -> Self { Self { state: Spinlock::new(state) } }

    /// Lock the desktop's window state without entering any process: for
    /// requests that act on the tree alone. Every lock is taken under the GUI
    /// lock, so a held lock here is the same request locking twice, which
    /// would spin forever: it is refused loudly instead.
    /// # C: O(1) # Lk: desktop windows, under GUI
    pub fn lock(&self) -> Guard<'_, WindowManager, WindowLockClass> {
        match self.state.try_lock() { Some(state) => state, None => panic!("desktop window state locked twice by one request") }
    }
}

/// Process keys handed out so far; zero names no process.
static NEXT_PROCESS: AtomicU64 = AtomicU64::new(1);

/// One process's access to its desktop's window state. `group` names the
/// process's threads: a request one of them makes runs as its thread input.
pub struct WindowView { desktop: Arc<DesktopWindows>, process: u64, group: Option<Weak<ThreadGroup>> }

impl WindowView {
    /// A new process attached to `desktop`, with a key no other process has
    /// held. # C: O(1)
    pub fn new(desktop: Arc<DesktopWindows>) -> Self {
        Self { desktop, process: NEXT_PROCESS.fetch_add(1, Ordering::Relaxed), group: None }
    }

    /// The view of the process whose threads are `group`'s. # C: O(1)
    pub fn for_group(mut self, group: Weak<ThreadGroup>) -> Self { self.group = Some(group); self }

    /// A process alone on a desktop of its own, built from `state`. # C: O(1)
    pub fn private(state: WindowManager) -> Self { Self::new(Arc::new(DesktopWindows::from_state(state))) }

    /// Lock the desktop's window state and run as this process, and as the
    /// calling thread's input when the caller is one of its threads.
    /// # C: O(N_processes + N_inputs) # Lk: desktop windows
    pub fn lock(&self) -> Guard<'_, WindowManager, WindowLockClass> {
        let mut state = self.desktop.lock();
        state.enter_process(self.process);
        state.enter_thread(self.group.as_ref().and_then(current::member_tid));
        state
    }

    /// The desktop window state this view reaches. # C: O(1)
    pub fn desktop(&self) -> &Arc<DesktopWindows> { &self.desktop }

    /// This process's key. # C: O(1)
    pub fn process(&self) -> u64 { self.process }

    /// Whether `other` reaches the same desktop. # C: O(1)
    pub fn same_desktop(&self, other: &WindowView) -> bool { Arc::ptr_eq(&self.desktop, &other.desktop) }
}

// The calling thread, when it is one of a process's threads.
#[cfg(target_os = "oxide-kernel")]
#[path = "desktop_windows/kernel.rs"]
mod current;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "desktop_windows/hosted.rs"]
mod current;

impl Drop for WindowView {
    /// The process left: its classes and other per-process fields go.
    /// # C: O(N_processes) # Lk: desktop windows
    fn drop(&mut self) { self.desktop.lock().exit_process(self.process); }
}
