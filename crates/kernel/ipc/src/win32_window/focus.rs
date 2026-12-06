//! Active and focus window records: the server half of activation. Each edit
//! answers the previous window and queues nothing; the notifications are sent
//! in order by the activation owner (`syscalls nt_window::activation`).
use super::*;

impl WindowManager {
    /// # C: O(1)
    pub fn active_window(&self) -> Option<WindowId> { self.active }
    /// Window that owns the caret, and where the caret sits.
    /// # C: O(N_queues)
    pub fn caret_placement(&self) -> Option<(WindowId, super::WindowRect)> {
        self.queues.iter().find_map(|(_, queue)| queue.caret_placement())
    }

    /// Record `window` (`None` deactivates) as the active window, answering
    /// the previous one. Callers choose the window; the record admits any.
    /// # C: O(N_windows); # Sleeps: no
    pub fn set_active(&mut self, window: Option<WindowId>) -> Result<Option<WindowId>, WindowError> {
        if let Some(id) = window { self.get(id).ok_or(WindowError::NoSuchWindow)?; }
        if window.is_some() { self.note_active_input(); }
        Ok(core::mem::replace(&mut self.active, window))
    }
}
