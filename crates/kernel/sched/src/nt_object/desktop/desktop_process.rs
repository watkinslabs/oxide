//! The desktop process (`31fl§6`): which process runs a desktop's window,
//! whether one is being started, and when the desktop is closed under it.
//!
//! The first request for a desktop window that finds none starts the desktop
//! process; a parentless desktop-class window created while the desktop has
//! no window becomes its window, owned by the creating thread. Once the owner
//! is the desktop's only attached process, the desktop is closed after a grace
//! period that any new attachment cancels.
use alloc::sync::{Arc, Weak};
use core::num::NonZeroU32;
use crate::thread_group::ThreadGroup;
use super::{DesktopRoot, NtDesktop};

/// Whether a desktop process is being started.
#[derive(Default)]
enum Launch { #[default] Idle, Starting, Running(Weak<ThreadGroup>) }

/// The desktop's window and its desktop-process state, under one lock.
#[derive(Default)]
pub(super) struct DesktopProcess {
    pub(super) root: Option<DesktopRoot>,
    launch: Launch,
    /// The process whose thread created the desktop's window.
    owner: Option<Weak<ThreadGroup>>,
    /// Armed close generation; zero when no close is pending.
    close: u64,
    generation: u64,
}

/// What one desktop-window request must do.
pub enum RootRequest {
    /// The desktop has its window.
    Root(u32),
    /// No window and no desktop process: the caller starts one, then reports
    /// `launch_started` or `launch_abandoned`.
    Launch,
    /// A desktop process is starting; wait for it (`None`: not yet created).
    Wait(Option<Arc<ThreadGroup>>),
    /// The caller is the starting desktop process itself, which has not yet
    /// created the window it would be waiting for.
    Starting,
}

impl NtDesktop {
    /// Decide one desktop-window request from `caller`. # C: O(1)
    pub fn request_root(&self, caller: &Arc<ThreadGroup>) -> RootRequest {
        let mut process = self.process.lock();
        if let Some(root) = process.root { return RootRequest::Root(root.hwnd()); }
        match &process.launch {
            Launch::Starting => RootRequest::Wait(None),
            Launch::Running(group) => match group.upgrade() {
                Some(group) if Arc::ptr_eq(&group, caller) => RootRequest::Starting,
                Some(group) if group.group_exit_status().is_none() => RootRequest::Wait(Some(group)),
                _ => { process.launch = Launch::Starting; RootRequest::Launch }
            },
            Launch::Idle => { process.launch = Launch::Starting; RootRequest::Launch }
        }
    }
    /// The desktop process the `Launch` answer asked for now exists. # C: O(1)
    pub fn launch_started(&self, group: &Arc<ThreadGroup>) {
        let mut process = self.process.lock();
        if matches!(process.launch, Launch::Starting) { process.launch = Launch::Running(Arc::downgrade(group)); }
    }
    /// The desktop process the `Launch` answer asked for could not be started. # C: O(1)
    pub fn launch_abandoned(&self) {
        let mut process = self.process.lock();
        if matches!(process.launch, Launch::Starting) { process.launch = Launch::Idle; }
    }
    /// Make `hwnd`, a parentless desktop-class window `owner` just created,
    /// this desktop's window if it has none. False when it already has one:
    /// the new window is then an ordinary window. # C: O(1)
    pub fn adopt_root(&self, hwnd: u32, owner: &Arc<ThreadGroup>) -> bool {
        let Some(hwnd) = NonZeroU32::new(hwnd) else { return false; };
        let mut process = self.process.lock();
        if process.root.is_some() { return false; }
        process.root = Some(DesktopRoot { hwnd });
        process.owner = Some(Arc::downgrade(owner));
        process.launch = Launch::Idle;
        true
    }
    /// The process running this desktop's window, while it exists. # C: O(1)
    pub fn root_owner(&self) -> Option<Arc<ThreadGroup>> { self.process.lock().owner.as_ref().and_then(Weak::upgrade) }
    /// A process attached: any pending close is cancelled. # C: O(1)
    pub fn user_joined(&self) { self.process.lock().close = 0; }
    /// A process detached, leaving `remaining` attached, `owner_attached`
    /// saying whether the root owner is one of them. Arms and answers a close
    /// generation when the owner is all that remains and none is pending.
    /// # C: O(1)
    pub fn user_left(&self, remaining: usize, owner_attached: bool) -> Option<u64> {
        let mut process = self.process.lock();
        if remaining != 1 || !owner_attached || process.close != 0 || process.owner.is_none() { return None; }
        process.generation = process.generation.wrapping_add(1).max(1);
        process.close = process.generation;
        Some(process.close)
    }
    /// The grace period of close `generation` ended: true, consuming it, when
    /// no attachment cancelled it. # C: O(1)
    pub fn close_due(&self, generation: u64) -> bool {
        let mut process = self.process.lock();
        if generation == 0 || process.close != generation { return false; }
        process.close = 0; true
    }
}

/// Close decision for one detaching process, taken with no membership lock
/// held: the desktop it left, its root owner's current default desktop, and
/// the count still attached. # C: O(1)
pub fn close_after_detach(desktop: &NtDesktop, left: &Arc<super::NtObject>, leaving: &Arc<ThreadGroup>) -> Option<u64> {
    let owner = desktop.root_owner()?;
    if Arc::ptr_eq(&owner, leaving) { return None; }
    let attached = owner.nt_default_desktop.lock().object().is_some_and(|object| Arc::ptr_eq(&object, left));
    desktop.user_left(desktop.users(), attached)
}

#[cfg(test)]
#[path = "desktop_process_tests.rs"]
mod tests;
