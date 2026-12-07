//! The desktop window record (`31fl§6`): created with its desktop's window
//! state, thread-less, class `#32769`, covering the display; a parentless
//! desktop-class window created while it is thread-less adopts it.
use super::*;
use super::styles::{WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_POPUP, WS_VISIBLE};

/// Styles the desktop window is created with.
pub const DESKTOP_ROOT_STYLE: u32 = WS_POPUP | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN;

impl WindowManager {
    /// Create this window state's desktop window: owned by no thread, no
    /// procedure, class `#32769`, window and client rectangle `rect`, DPI
    /// awareness `dpi_context` (the reference creates it per-monitor aware).
    /// Refused when the state already has one. # C: O(N_windows)
    pub fn create_desktop_root(&mut self, rect: WindowRect, dpi_context: u32) -> Result<WindowId, WindowError> {
        if self.desktop_root().is_some() { return Err(WindowError::InvalidParent); }
        let queued = self.queues.iter().any(|(tid, _)| *tid == THREADLESS);
        let id = self.create(THREADLESS, None, 0)?;
        // A thread-less window has no queue: posts to it are refused.
        if !queued { self.queues.retain(|(tid, _)| *tid != THREADLESS); }
        let entry = &mut self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?.1;
        entry.class_atom = Some(DESKTOP_CLASS_ATOM);
        entry.style = DESKTOP_ROOT_STYLE;
        entry.desktop_root = true;
        entry.dpi_context = dpi_context;
        self.set_rect(id, rect)?;
        let entry = &mut self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?.1;
        entry.client_rect = Some(rect);
        Ok(id)
    }

    /// This window state's desktop window. # C: O(N_windows)
    pub fn desktop_root(&self) -> Option<WindowId> { self.windows.iter().find(|(_, entry)| entry.desktop_root).map(|(id, _)| *id) }

    /// Hand the thread-less desktop window to `owner_tid`, which asked for a
    /// parentless desktop-class window: it takes the class's procedure and
    /// extra bytes and becomes the window's thread. The extra bytes come back
    /// when there is no desktop window or a thread already owns it.
    /// # C: O(N_windows)
    pub(super) fn adopt_desktop_root(&mut self, owner_tid: u64, wndproc: u64, unicode: bool, extra: WindowExtra) -> Result<WindowId, WindowExtra> {
        let process = self.process_key;
        let Some(id) = self.desktop_root() else { return Err(extra); };
        let Some((_, entry)) = self.windows.iter_mut().find(|(window, _)| *window == id) else { return Err(extra); };
        if entry.owner_tid != THREADLESS { return Err(extra); }
        entry.owner_tid = owner_tid;
        entry.wndproc = wndproc;
        entry.unicode = unicode;
        entry.extra = extra;
        entry.process = process;
        if self.queues.iter().all(|(tid, _)| *tid != owner_tid) { let queue = self.new_queue(); self.queues.push((owner_tid, queue)); }
        Ok(id)
    }

    /// Detach the desktop window from its exiting thread: the window outlives
    /// it, thread-less again. # C: O(N_windows)
    pub(super) fn detach_desktop_root(&mut self, tid: u64) {
        for (_, entry) in self.windows.iter_mut().filter(|(_, entry)| entry.desktop_root && entry.owner_tid == tid) {
            entry.owner_tid = THREADLESS;
            entry.wndproc = 0;
        }
    }
}

/// Owner thread id of a window no thread owns.
pub const THREADLESS: u64 = 0;

#[cfg(test)]
#[path = "tests/desktop_root.rs"]
mod tests;
