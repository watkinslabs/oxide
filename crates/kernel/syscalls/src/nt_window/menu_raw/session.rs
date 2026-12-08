//! One menu-tracking session: which popup window shows which menu, whether
//! cancellation has been requested, and the resumable loop state one tracking
//! thread parks in the process record while a window procedure runs.
extern crate alloc;
use alloc::vec::Vec;
use ipc::win32_menu::track_loop::TrackLoop;


/// The cancellation record the tracking thread publishes: which window owns
/// the menu, the window showing the top menu once it is open, whether the top
/// menu is the owner's menu bar, and whether `NtUserEndMenu` has asked the loop
/// to stop.
pub(crate) struct MenuCancel { pub owner: u64, pub top_popup: u64, pub exit: bool, pub bar: bool }

impl MenuCancel {
    /// A popup menu's tracking. # C: O(1)
    pub(crate) const fn new(owner: u64) -> Self { Self { owner, top_popup: 0, exit: false, bar: false } }
    /// A menu bar's or system menu's tracking from its owner. # C: O(1)
    pub(crate) const fn bar(owner: u64) -> Self { Self { owner, top_popup: 0, exit: false, bar: true } }

    /// The window the active menu is drawn in: the owner for a menu bar, which
    /// is drawn in place, else the window showing the top popup once open.
    /// # C: O(1)
    pub(crate) const fn active_window(&self) -> u64 { if self.bar { self.owner } else { self.top_popup } }

    /// DestroyWindow of `hwnd` ends tracking first when the active menu is
    /// drawn in it, so the loop never outlives the window its menu belongs to.
    /// # C: O(1)
    pub(crate) fn end_for_destroy(&mut self, hwnd: u64) -> Option<u64> {
        if hwnd == 0 || hwnd != self.active_window() { return None; }
        self.end()
    }

    /// `NtUserEndMenu`: raise the stop flag once, answering the window whose
    /// queue wakes the loop, or `None` when the loop is already leaving.
    /// # C: O(1)
    pub(crate) fn end(&mut self) -> Option<u64> {
        if self.exit { return None; }
        self.exit = true;
        Some(self.owner)
    }

    /// WM_CANCELMODE's menu half ends tracking only for the menu's owner or
    /// the window showing its top menu; cancelling any other window of the
    /// thread leaves the menu open. # C: O(1)
    pub(crate) fn end_for(&mut self, hwnd: u64) -> Option<u64> {
        if hwnd == 0 || (hwnd != self.owner && hwnd != self.top_popup) { return None; }
        self.end()
    }
}

/// The popup windows one tracking session has open, innermost last.
pub(crate) struct MenuSession { pub owner: u64, open: Vec<(u32, u64)> }

impl MenuSession {
    /// # C: O(1)
    pub(crate) fn new(owner: u64) -> Self { Self { owner, open: Vec::new() } }

    /// The window showing the first menu this session opened. # C: O(1)
    pub(crate) fn top_popup(&self) -> Option<u64> { self.open.first().map(|(_, hwnd)| *hwnd) }

    /// Retain the window showing one menu. # C: O(N_open)
    pub(crate) fn opened(&mut self, menu: u32, hwnd: u64) {
        self.open.retain(|(candidate, _)| *candidate != menu);
        self.open.push((menu, hwnd));
    }

    /// Forget the window showing one menu, reporting it. # C: O(N_open)
    pub(crate) fn closed(&mut self, menu: u32) -> Option<u64> {
        let index = self.open.iter().position(|(candidate, _)| *candidate == menu)?;
        Some(self.open.remove(index).1)
    }

    /// # C: O(N_open)
    pub(crate) fn window_of(&self, menu: u32) -> Option<u64> {
        self.open.iter().find(|(candidate, _)| *candidate == menu).map(|(_, hwnd)| *hwnd)
    }

    /// Every open popup, innermost first: the order the chain is searched for
    /// the menu a point falls on and unwound when tracking ends. # C: O(N_open)
    pub(crate) fn innermost_first(&self) -> Vec<(u32, u64)> {
        let mut chain = self.open.clone();
        chain.reverse();
        chain
    }
}

/// The tracking loop of one thread, parked in the process record while the
/// window procedure a step armed runs in the client. The loop is taken out to
/// be driven and put back before every suspension, so exactly one driver owns
/// it at a time.
pub(crate) struct PendingTrack { pub tid: u64, pub state: TrackLoop, pub session: MenuSession,
    /// Where `TrackPopupMenuEx` asked for the top menu to open.
    pub origin: (i32, i32) }

#[cfg(test)]
#[path = "../tests/menu_session.rs"]
mod tests;
