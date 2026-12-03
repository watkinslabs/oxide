//! A top level's extended-frame band and focus state, the two inputs that
//! decide what its band shows (`crate::frame_material`). Either changing
//! re-puts the retained surface, which `put_surface` composes.
use super::{Backend, BackendError, Rect};
use syscall::nt_compositor::extended_frame::ExtendedFrame;

impl Backend {
    /// Adopt a window's band. # C: O(surface pixels)
    pub(super) fn set_extended_frame(&mut self, hwnd: u32, band: ExtendedFrame) -> Result<(), BackendError> {
        let window = self.windows.get_mut(&hwnd).ok_or(BackendError::InvalidCommand)?;
        if std::mem::replace(&mut window.extended, band) == band { return Ok(()); }
        self.recompose(hwnd)
    }

    /// The desktop moved focus to or from a window. # C: O(surface pixels)
    pub(crate) fn note_frame_active(&mut self, hwnd: u32, focused: bool) {
        let Some(window) = self.windows.get_mut(&hwnd) else { return; };
        if std::mem::replace(&mut window.active, focused) == focused || window.extended == ExtendedFrame::None { return; }
        if let Err(error) = self.recompose(hwnd) { eprintln!("windows-compositor: frame-material hwnd={hwnd:#x} error={error:?}"); }
    }

    /// Put the whole held surface again; a surface that does not hold the
    /// whole window waits for the frames that complete it. # C: O(surface pixels)
    fn recompose(&self, hwnd: u32) -> Result<(), BackendError> {
        let window = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?;
        let Some(surface) = window.surface.as_ref() else { return Ok(()); };
        let whole = Rect { left: 0, top: 0, right: surface.width as i32, bottom: surface.height as i32 };
        if (surface.width, surface.height) != (window.width, window.height) || !surface.holds(whole) { return Ok(()); }
        self.repaint(hwnd, whole)
    }
}
