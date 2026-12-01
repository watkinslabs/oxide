//! Consume canonical scrollbar actions through the existing owners.
use super::SBM_SETSCROLLINFO;

pub trait ScrollActionSink {
    fn show_scrollbar(&mut self, hwnd: u64, bar: i32) -> bool;
    fn hide_scrollbar(&mut self, hwnd: u64, bar: i32) -> bool;
    fn enable_scroll_arrows(&mut self, hwnd: u64, bar: i32) -> bool;
    fn disable_scroll_arrows(&mut self, hwnd: u64, bar: i32) -> bool;
    /// SetWindowPos(..., SWP_FRAMECHANGED) through the position owner, run to
    /// completion before this returns; `false` when the position failed.
    fn frame_changed(&mut self, hwnd: u64, bar: i32) -> bool;
    fn repaint_scrollbar(&mut self, hwnd: u64, bar: i32, interior: bool) -> bool;
    /// `None` is transport failure; `Some(0)` is a valid synchronous LRESULT.
    fn send_scrollbar_message(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) -> Option<u64>;
}

/// Consume the canonical action result; `false` when an owner failed. SB_CTL
/// is a synchronous scrollbar window message, never a second nonclient
/// scrollbar state. A bar moving into or out of the frame takes the frame
/// change, then repaints its interior only when redrawn and still shown; the
/// arrow and refresh actions belong to a bar that stayed where it was.
/// # C: O(1) plus the owners; # Sleeps: yes
pub fn consume_actions<S: ScrollActionSink + ?Sized>(
    sink: &mut S, hwnd: u64, bar: i32, info_ptr: u64, redraw: bool,
    outcome: ipc::win32_window::ScrollOutcome,
) -> bool {
    let action = outcome.action;
    if action.control_message && sink.send_scrollbar_message(hwnd, SBM_SETSCROLLINFO, redraw as u64, info_ptr).is_none() { return false; }
    if bar == ipc::win32_window::SB_CTL { return true; }
    if action.hide || action.show {
        let moved = if action.show { sink.show_scrollbar(hwnd, bar) } else { sink.hide_scrollbar(hwnd, bar) };
        if !moved || !sink.frame_changed(hwnd, bar) { return false; }
        return !(redraw && action.show) || sink.repaint_scrollbar(hwnd, bar, true);
    }
    if action.disable_arrows && !sink.disable_scroll_arrows(hwnd, bar) { return false; }
    if action.enable_arrows && !sink.enable_scroll_arrows(hwnd, bar) { return false; }
    if action.repaint && !sink.repaint_scrollbar(hwnd, bar, action.redraw) { return false; }
    true
}
