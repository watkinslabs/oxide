//! Which window a queued keyboard message is for. The display hands keys to a
//! thread's queue in arrival order; the window each one reaches is the input
//! focus when the thread retrieves it, so keys typed ahead of a focus change
//! (a dialog mnemonic, Tab) reach the control that change selected. With no
//! focus the active window takes it as a system key. A character the display
//! produced for a key goes where that key goes, as a translated key would.
use super::*;

const WM_KEYDOWN: u32 = 0x0100;
const WM_SYSKEYDOWN: u32 = 0x0104;

impl WindowManager {
    /// The window this thread's keyboard input reaches now. # C: O(N_windows)
    fn keyboard_owner(&self, tid: u64) -> Option<(WindowId, bool)> {
        let owned = |id: WindowId| self.get(id).is_some_and(|record| record.owner_tid == tid);
        if let Some(focus) = self.focus.filter(|id| owned(*id)) { return Some((focus, false)); }
        self.active.filter(|id| owned(*id)).map(|active| (active, true))
    }

    /// Address every keyboard message still queued for `tid` to the window
    /// its input reaches now, and each display character queued behind one of
    /// them to the same window. With no such window, a key whose window is
    /// gone is dropped and still updates the thread's key state, and a
    /// character for a window that is gone is dropped.
    /// # C: O(N_queued * N_windows)
    pub(super) fn retarget_keyboard(&mut self, tid: u64) {
        let owner = self.keyboard_owner(tid);
        let Some(index) = self.queues.iter().position(|(id, _)| *id == tid) else { return; };
        let dead: Vec<bool> = self.queues[index].1.messages.iter()
            .map(|entry| entry.message.hwnd.is_some_and(|id| self.get(id).is_none())).collect();
        let queue = &mut self.queues[index].1;
        let pending = core::mem::take(&mut queue.messages);
        let mut behind_key = false;
        for (mut entry, gone) in pending.into_iter().zip(dead) {
            if let Some(transition) = entry.key {
                match owner {
                    Some((target, system)) => {
                        entry.message.hwnd = Some(target);
                        if system && (WM_KEYDOWN..WM_SYSKEYDOWN).contains(&entry.message.message) {
                            entry.message.message += WM_SYSKEYDOWN - WM_KEYDOWN;
                        }
                        behind_key = true;
                    }
                    None if gone => { queue.keyboard.apply(transition, false); behind_key = false; continue; }
                    None => behind_key = false,
                }
            } else if entry.hardware() { behind_key = false; }
            else if entry.after_input {
                match owner { Some((target, _)) if behind_key => entry.message.hwnd = Some(target), _ if gone => continue, _ => {} }
            }
            queue.messages.push_back(entry);
        }
    }
}

#[cfg(test)]
#[path = "tests/key_target.rs"]
mod tests;
