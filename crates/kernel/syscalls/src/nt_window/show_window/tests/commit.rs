//! Hosted tests change visibility the way a show does: through the position
//! commit, with size, position, stack and activation kept.
use ipc::win32_window::{WindowError, WindowId, WindowManager, WindowPosition};

/// SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE.
const KEEP: u32 = 0x0001 | 0x0002 | 0x0004 | 0x0010;
const SHOWWINDOW: u32 = 0x0040;
const HIDEWINDOW: u32 = 0x0080;

pub(crate) trait CommitShow {
    /// Answers the previous visibility.
    fn show(&mut self, tid: u64, id: WindowId, visible: bool) -> Result<bool, WindowError>;
}

impl CommitShow for WindowManager {
    fn show(&mut self, tid: u64, id: WindowId, visible: bool) -> Result<bool, WindowError> {
        let previous = self.get(id).ok_or(WindowError::NoSuchWindow)?.is_visible();
        let rect = self.rect(id).ok_or(WindowError::NoSuchWindow)?;
        let flags = KEEP | if visible { SHOWWINDOW } else { HIDEWINDOW };
        self.apply_position(tid, WindowPosition { window: id, rect, client: None, order: None, visible: Some(visible), flags })?;
        Ok(previous)
    }
}
