//! Backend creation acknowledgment belongs to the canonical HWND lifetime.
use super::*;

impl WindowManager {
    /// # C: O(windows)
    pub fn window_styles(&self, id: WindowId) -> Option<(u32, u32)> { self.get(id).map(|record| (record.style, record.ex_style)) }

    /// Styles outlive pending creation and remain owned by the HWND record.
    /// # C: O(windows)
    pub fn set_window_styles(&mut self, id: WindowId, style: u32, ex_style: u32) -> Result<(u32, u32), WindowError> {
        let (_, owned) = self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?;
        let record = &mut owned.record;
        let previous = (record.style, record.ex_style);
        record.style = style;
        record.ex_style = ex_style;
        owned.sync_scrollbar_visibility(style);
        Ok(previous)
    }

    /// # C: O(windows)
    pub fn presentation_ready(&self, id: WindowId) -> Option<bool> { self.get(id).map(|record| record.presentation_ready) }

    /// Set true only after backend Create ACK; clear before rollback/destruction.
    /// # C: O(windows)
    pub fn set_presentation_ready(&mut self, id: WindowId, ready: bool) -> Result<(), WindowError> {
        let record = self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?;
        record.1.presentation_ready = ready; Ok(())
    }

    /// Windows whose display creation was acknowledged: the only windows the
    /// display holds a counterpart for. Read before a removal, since removal
    /// discards the records that say so. # C: O(windows)
    pub fn presented(&self) -> Vec<WindowId> {
        self.windows.iter().filter_map(|(id, owned)| owned.record.presentation_ready.then_some(*id)).collect()
    }
}

/// Of `removed`, in its order, the windows whose display counterpart goes
/// with them: those in `presented` before the removal. A desktop's own window,
/// a message-only window, one the null display driver accepted and one whose
/// creation the display never acknowledged have no counterpart, and a destroy
/// naming one is a request the display refuses.
/// # C: O(removed * presented)
pub fn display_retirements(removed: &[WindowId], presented: &[WindowId]) -> Vec<WindowId> {
    removed.iter().copied().filter(|id| presented.contains(id)).collect()
}

#[cfg(test)]
#[path = "tests/presentation.rs"]
mod tests;
