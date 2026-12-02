//! EnableWindow notification order. Disabling first tells the window to leave
//! any modal mode it runs (a tracked menu, a capture), even when it is already
//! disabled; an actual transition is then announced to accessibility and to
//! the window itself.
use ipc::win32_window::EnableOutcome;

pub(crate) const WM_ENABLE: u32 = 0x000a;
pub(crate) const WM_CANCELMODE: u32 = 0x001f;
pub(crate) const EVENT_OBJECT_STATECHANGE: u32 = 0x800a;

/// What EnableWindow needs from the window system.
pub(crate) trait EnableHost {
    /// A synchronous send; its result is ignored by this owner.
    fn send(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64);
    /// The WS_DISABLED edit and the focus loss it implies; `None` names no
    /// window this caller may change.
    fn commit(&mut self, hwnd: u64, enable: bool) -> Option<EnableOutcome>;
    /// An accessibility event for the window object itself.
    fn win_event(&mut self, event: u32, hwnd: u64);
}

/// EnableWindow for `hwnd`: the transition the edit reported, whose
/// `previously_disabled` is what the call answers. # C: O(1) plus the host
pub(crate) fn enable(h: &mut impl EnableHost, hwnd: u64, enable: bool) -> Option<EnableOutcome> {
    if !enable { h.send(hwnd, WM_CANCELMODE, 0, 0); }
    let outcome = h.commit(hwnd, enable)?;
    if outcome.changed {
        h.win_event(EVENT_OBJECT_STATECHANGE, hwnd);
        h.send(hwnd, WM_ENABLE, enable as u64, 0);
    }
    Some(outcome)
}
