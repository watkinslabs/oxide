//! A top level's extended-frame band and focus state, the two inputs that
//! decide what its band shows (`crate::frame_material`). The band is in the
//! top level's coordinates and covers its whole window tree: a child window's
//! pixels inside it are composed exactly as the top level's own are. Either
//! input changing re-puts every held surface of the tree.
use super::{Backend, BackendError, Rect, Window};
use syscall::nt_compositor::extended_frame::ExtendedFrame;

/// Where one window's pixels sit in its top level's band.
#[derive(Clone, Copy)]
pub(super) struct Placement { band: ExtendedFrame, material: u32, dx: i64, dy: i64, width: u32, height: u32 }

impl Placement {
    /// What the display shows for the window's pixel (x, y). # C: O(1)
    pub(super) fn shown(self, x: i64, y: i64, pixel: u32) -> u32 {
        let (Ok(x), Ok(y)) = (u32::try_from(x + self.dx), u32::try_from(y + self.dy)) else { return pixel; };
        crate::frame_material::shown(self.band, self.material, x, y, self.width, self.height, pixel)
    }
}

impl Backend {
    /// The band a window's pixels fall under: its top level's, offset by the
    /// window's position inside that top level; none without a band.
    /// # C: O(depth * log N_windows)
    pub(super) fn band_placement(&self, window: &Window) -> Option<Placement> {
        let (mut dx, mut dy, mut at) = (0i64, 0i64, window);
        for _ in 0..=self.windows.len() {
            if at.parent == self.root {
                if at.extended == ExtendedFrame::None { return None; }
                return Some(Placement { band: at.extended, material: crate::frame_material::material(at.active), dx, dy, width: at.width, height: at.height });
            }
            dx += i64::from(at.rect.left); dy += i64::from(at.rect.top);
            at = self.windows.get(self.xid_to_hwnd.get(&at.parent)?)?;
        }
        None
    }

    /// Adopt a window's band. # C: O(tree pixels)
    pub(super) fn set_extended_frame(&mut self, hwnd: u32, band: ExtendedFrame) -> Result<(), BackendError> {
        let window = self.windows.get_mut(&hwnd).ok_or(BackendError::InvalidCommand)?;
        if std::mem::replace(&mut window.extended, band) == band { return Ok(()); }
        self.recompose(hwnd)
    }

    /// The desktop moved focus to or from a window. # C: O(tree pixels)
    pub(crate) fn note_frame_active(&mut self, hwnd: u32, focused: bool) {
        let Some(window) = self.windows.get_mut(&hwnd) else { return; };
        if std::mem::replace(&mut window.active, focused) == focused || window.extended == ExtendedFrame::None { return; }
        if let Err(error) = self.recompose(hwnd) { eprintln!("windows-compositor: frame-material hwnd={hwnd:#x} error={error:?}"); }
    }

    /// Put every whole held surface of the window's tree again, parents
    /// first; a surface that does not hold its whole window waits for the
    /// frames that complete it. # C: O(tree pixels + N_windows^2)
    fn recompose(&self, hwnd: u32) -> Result<(), BackendError> {
        let xid = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?.xid;
        let mut tree = self.subtree(xid);
        tree.reverse();
        let mut result = Ok(());
        for id in core::iter::once(hwnd).chain(tree) {
            let Some(window) = self.windows.get(&id) else { continue; };
            let Some(surface) = window.surface.as_ref() else { continue; };
            let whole = Rect { left: 0, top: 0, right: surface.width as i32, bottom: surface.height as i32 };
            if (surface.width, surface.height) != (window.width, window.height) || whole.right == 0 || whole.bottom == 0 || !surface.holds(whole) { continue; }
            result = result.and(self.repaint(id, whole));
        }
        result
    }
}
