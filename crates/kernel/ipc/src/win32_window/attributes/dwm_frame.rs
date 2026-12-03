//! Extended-frame margins: how far a window extends its frame into its client
//! area, and the band of its window surface that frame material lies behind.
//! The band is the nonclient inset the client rectangle takes off the window
//! rectangle plus the margin on each side; any negative margin extends the
//! frame over the whole client, and all-zero margins extend nothing.
use super::*;
use syscall::nt_compositor::extended_frame::ExtendedFrame;
use syscall::nt_compositor::MAX_DIMENSION;

/// Margins in MARGINS field order.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DwmMargins { pub left: i32, pub right: i32, pub top: i32, pub bottom: i32 }

/// The band `margins` extends over a window whose rectangle is `window` and
/// whose client rectangle, in the same coordinates, is `client`. # C: O(1)
pub fn extended_frame(window: WindowRect, client: WindowRect, margins: DwmMargins) -> ExtendedFrame {
    let m = margins;
    if m.left < 0 || m.right < 0 || m.top < 0 || m.bottom < 0 { return ExtendedFrame::Whole; }
    if m == DwmMargins::default() { return ExtendedFrame::None; }
    let (left, top, right, bottom) = super::super::nonclient_create::insets(window, client);
    let edge = |inset: i32, margin: i32| (i64::from(inset.max(0)) + i64::from(margin)).min(i64::from(MAX_DIMENSION)) as u32;
    ExtendedFrame::Band { left: edge(left, m.left), top: edge(top, m.top), right: edge(right, m.right), bottom: edge(bottom, m.bottom) }
}

impl WindowManager {
    /// Margins one window last stored, absent when it never stored any.
    /// # C: O(N_windows)
    pub fn dwm_margins(&self, id: WindowId) -> Option<DwmMargins> {
        self.attributes(id).and_then(|entry| entry.dwm_margins)
    }

    /// Replace one window's margins. # C: O(N_windows)
    pub fn set_dwm_margins(&mut self, id: WindowId, margins: DwmMargins) -> Result<(), WindowError> {
        self.attributes_mut(id)?.dwm_margins = Some(margins);
        Ok(())
    }

    /// The band one window's stored margins extend over its current window
    /// surface; no band when it stored none. # C: O(N_windows)
    pub fn window_extended_frame(&self, id: WindowId) -> Option<ExtendedFrame> {
        let margins = self.dwm_margins(id)?;
        Some(extended_frame(self.rect(id)?, self.client_rect_raw(id)?, margins))
    }
}
