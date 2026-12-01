//! Per-window DPI awareness context: the one owner every DPI query, call
//! header and creation decision reads.
use super::*;

impl WindowManager {
    /// Fix one window's awareness context at creation. A top-level window takes
    /// `thread_context` (the creating thread's, already adjusted for creation);
    /// a child takes its parent's, whatever the thread's is. Answers the
    /// context stored. # C: O(N_windows)
    pub fn set_creation_dpi_context(&mut self, id: WindowId, thread_context: u32) -> Result<u32, WindowError> {
        let parent = self.get(id).ok_or(WindowError::NoSuchWindow)?.parent;
        let context = match parent { Some(parent) => self.get(parent).ok_or(WindowError::InvalidParent)?.dpi_context, None => thread_context };
        let entry = &mut self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?.1;
        entry.record.dpi_context = context;
        Ok(context)
    }

    /// The window's awareness context; `None` for an unknown window.
    /// # C: O(N_windows)
    pub fn window_dpi_context(&self, id: WindowId) -> Option<u32> { self.get(id).map(|record| record.dpi_context) }
}

#[cfg(test)]
#[path = "tests/window_dpi.rs"]
mod tests;
