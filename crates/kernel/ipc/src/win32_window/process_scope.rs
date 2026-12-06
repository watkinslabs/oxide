//! Per-process slice of one desktop's window state.
//!
//! A desktop owns one window tree, its queues and its input state for every
//! process attached to it. What the window server keeps per process instead —
//! registered classes, the client's window-procedure handles, raw-input
//! registrations, cursor objects, scrollbar tracking — is swapped in for the
//! process a request runs as (`enter_process`), so every lookup that names a
//! class by atom or name answers the caller's own registration. Focus, active
//! and capture windows travel with the process here as well (KI-1760: the
//! reference keeps them per thread input).
use super::*;

/// The fields one process keeps on its desktop's window state.
#[derive(Default)]
pub(super) struct ProcessScope { classes: Vec<WindowClass>, winprocs: Option<winproc::WinProcs>,
    focus: Option<WindowId>, active: Option<WindowId>, capture: Option<WindowId>,
    menu_owner: Option<WindowId>, move_size: Option<WindowId>, scroll_track: scroll::track::ScrollTracker,
    cursors: cursor_object::CursorIcons, current_cursor: u64, cursor_count: i32,
    raw_input: rawinput::RawRegistrations, pointer_frame: u32 }

impl ProcessScope {
    /// Drop every reference to a window that no longer exists. # C: O(1)
    fn forget_window(&mut self, id: WindowId) {
        for slot in [&mut self.focus, &mut self.active, &mut self.capture, &mut self.menu_owner, &mut self.move_size] {
            if *slot == Some(id) { *slot = None; }
        }
    }
}

impl WindowManager {
    /// Process the current request runs as; zero before any process entered.
    /// # C: O(1)
    pub fn process_key(&self) -> u64 { self.process_key }

    /// Run the following requests as process `key`: park the slice of the
    /// process that ran last and bring `key`'s in, fresh on first entry.
    /// # C: O(N_processes)
    pub fn enter_process(&mut self, key: u64) {
        if key == self.process_key { return; }
        let parked = self.take_scope();
        if self.process_key != 0 && self.parked.try_reserve(1).is_ok() { self.parked.push((self.process_key, parked)); }
        let next = match self.parked.iter().position(|(owner, _)| *owner == key) {
            Some(index) => self.parked.swap_remove(index).1,
            None => ProcessScope::default(),
        };
        self.put_scope(next);
        self.process_key = key;
    }

    /// Retire process `key`: its classes, procedure handles and every other
    /// per-process field go with it. Its windows went with its threads.
    /// # C: O(N_processes)
    pub fn exit_process(&mut self, key: u64) {
        if key == 0 { return; }
        if key == self.process_key { let _ = self.take_scope(); self.put_scope(ProcessScope::default()); self.process_key = 0; return; }
        self.parked.retain(|(owner, _)| *owner != key);
    }

    /// An empty queue owned by a thread of the process running now.
    /// # C: O(1)
    pub(super) fn new_queue(&self) -> MessageQueue { MessageQueue { process: self.process_key, ..MessageQueue::default() } }

    /// Whether thread `tid` owns any window on this desktop: such a thread
    /// keeps its desktop (`SetThreadDesktop` is refused as busy). # C: O(N_windows)
    pub fn thread_owns_windows(&self, tid: u64) -> bool { self.windows.iter().any(|(_, window)| window.owner_tid == tid) }

    /// Process key of the thread that owns queue `tid`, if it has one.
    /// # C: O(N_queues)
    pub fn queue_process(&self, tid: u64) -> Option<u64> {
        self.queues.iter().find(|(owner, _)| *owner == tid).map(|(_, queue)| queue.process)
    }

    /// Clear a removed window from every parked process slice. # C: O(N_processes)
    pub(super) fn forget_parked_window(&mut self, id: WindowId) {
        for (_, scope) in &mut self.parked { scope.forget_window(id); }
    }

    /// Registered classes of process `key`, current or parked. # C: O(N_processes)
    fn classes_of(&self, key: u64) -> &[WindowClass] {
        if key == 0 || key == self.process_key { return &self.classes; }
        self.parked.iter().find(|(owner, _)| *owner == key).map_or(&[], |(_, scope)| scope.classes.as_slice())
    }

    /// The class a window was created with, read from its creating process's
    /// registrations: a window of another process names that process's class.
    /// # C: O(N_windows + N_classes + N_processes)
    pub(super) fn window_class(&self, id: WindowId) -> Option<&WindowClass> {
        let record = self.get(id)?;
        let atom = record.class_atom?;
        self.classes_of(record.process).iter().find(|class| class.atom == atom)
    }

    /// Mutable form of `window_class`. # C: O(N_windows + N_classes + N_processes)
    pub(super) fn window_class_mut(&mut self, id: WindowId) -> Option<&mut WindowClass> {
        let record = self.get(id)?;
        let atom = record.class_atom?;
        let classes = if record.process == 0 || record.process == self.process_key { &mut self.classes }
            else { &mut self.parked.iter_mut().find(|(owner, _)| *owner == record.process)?.1.classes };
        classes.iter_mut().find(|class| class.atom == atom)
    }

    fn take_scope(&mut self) -> ProcessScope {
        ProcessScope { classes: core::mem::take(&mut self.classes), winprocs: Some(core::mem::replace(&mut self.winprocs, winproc::WinProcs::new())),
            focus: self.focus.take(), active: self.active.take(), capture: self.capture.take(),
            menu_owner: self.menu_owner.take(), move_size: self.move_size.take(), scroll_track: core::mem::take(&mut self.scroll_track),
            cursors: core::mem::take(&mut self.cursors), current_cursor: core::mem::take(&mut self.current_cursor),
            cursor_count: core::mem::take(&mut self.cursor_count), raw_input: core::mem::take(&mut self.raw_input),
            pointer_frame: core::mem::take(&mut self.pointer_frame) }
    }

    fn put_scope(&mut self, scope: ProcessScope) {
        self.classes = scope.classes; self.winprocs = scope.winprocs.unwrap_or_else(winproc::WinProcs::new);
        self.focus = scope.focus; self.active = scope.active; self.capture = scope.capture;
        self.menu_owner = scope.menu_owner; self.move_size = scope.move_size; self.scroll_track = scope.scroll_track;
        self.cursors = scope.cursors; self.current_cursor = scope.current_cursor; self.cursor_count = scope.cursor_count;
        self.raw_input = scope.raw_input; self.pointer_frame = scope.pointer_frame;
    }
}

#[cfg(test)]
#[path = "tests/process_scope.rs"]
mod tests;
