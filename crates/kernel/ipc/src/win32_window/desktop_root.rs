//! The desktop's two root records (`31fl§6`), created with its window state
//! and thread-less: the desktop window, class `#32769`, covering the display,
//! which a parentless desktop-class window created while it is thread-less
//! adopts; and the message-only top window, class `Message`, the parent
//! HWND_MESSAGE names.
use super::*;
use super::styles::{WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_POPUP, WS_VISIBLE};

/// Styles the desktop window is created with.
pub const DESKTOP_ROOT_STYLE: u32 = WS_POPUP | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN;
/// Styles the message-only top window is created with: never visible.
pub const MESSAGE_ROOT_STYLE: u32 = WS_POPUP | WS_CLIPSIBLINGS | WS_CLIPCHILDREN;
/// The message-only top window's rectangle, the one the desktop process
/// creates it with.
pub const MESSAGE_ROOT_RECT: WindowRect = WindowRect { left: 0, top: 0, right: 100, bottom: 100 };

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

    /// Create this window state's message-only top window: owned by no
    /// thread, no procedure, class `class_atom` (the `Message` class's user
    /// atom), never visible, at `MESSAGE_ROOT_RECT`. Refused when the state
    /// already has one. # C: O(N_windows)
    pub fn create_message_root(&mut self, class_atom: u16, dpi_context: u32) -> Result<WindowId, WindowError> {
        if self.message_root().is_some() { return Err(WindowError::InvalidParent); }
        let queued = self.queues.iter().any(|(tid, _)| *tid == THREADLESS);
        let id = self.create(THREADLESS, None, 0)?;
        if !queued { self.queues.retain(|(tid, _)| *tid != THREADLESS); }
        let entry = &mut self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?.1;
        entry.class_atom = Some(class_atom);
        entry.style = MESSAGE_ROOT_STYLE;
        entry.message_root = true;
        entry.dpi_context = dpi_context;
        self.set_rect(id, MESSAGE_ROOT_RECT)?;
        let entry = &mut self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?.1;
        entry.client_rect = Some(MESSAGE_ROOT_RECT);
        Ok(id)
    }

    /// This window state's message-only top window. # C: O(N_windows)
    pub fn message_root(&self) -> Option<WindowId> { self.windows.iter().find(|(_, entry)| entry.message_root).map(|(id, _)| *id) }

    /// This window state's desktop window. # C: O(N_windows)
    pub fn desktop_root(&self) -> Option<WindowId> { self.windows.iter().find(|(_, entry)| entry.desktop_root).map(|(id, _)| *id) }

    /// Hand a thread-less root to `owner_tid`, which asked for a parentless
    /// window of its class: the desktop window for the desktop class, the
    /// message-only top window for the `Message` class. It takes the class's
    /// procedure and extra bytes and becomes the window's thread. The extra
    /// bytes come back when the class names no root, there is none, or a
    /// thread already owns it. # C: O(N_windows)
    pub(super) fn adopt_root(&mut self, owner_tid: u64, atom: u16, wndproc: u64, unicode: bool, extra: WindowExtra) -> Result<WindowId, WindowExtra> {
        let process = self.process_key;
        let id = if atom == DESKTOP_CLASS_ATOM { self.desktop_root() } else { self.message_root().filter(|root| self.get(*root).is_some_and(|r| r.class_atom == Some(atom))) };
        let Some(id) = id else { return Err(extra); };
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

    /// Detach both roots from their exiting thread: they outlive it,
    /// thread-less again. # C: O(N_windows)
    pub(super) fn detach_roots(&mut self, tid: u64) {
        for (_, entry) in self.windows.iter_mut().filter(|(_, entry)| entry.is_root() && entry.owner_tid == tid) {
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
#[cfg(test)]
#[path = "tests/message_root.rs"]
mod message_tests;
