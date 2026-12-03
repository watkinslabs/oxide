//! Which window a queued keyboard message is for. The display hands keys to a
//! thread's queue in arrival order; the window each one reaches is the input
//! focus when the thread retrieves it, so keys typed ahead of a focus change
//! (a dialog mnemonic, Tab) reach the control that change selected. With no
//! focus the active window takes it as a system key. A character the display
//! produced for a key goes where that key goes, as a translated key would.
//! The window the display reported a key on chooses the process's input and
//! nothing more: a sibling it stacks above, or another top-level window of
//! the process, never takes the focus's keys.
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

    /// The window a key the display reported on `source` is queued for: the
    /// input focus, else the active window, else `source` itself. Retrieval
    /// addresses it again (`retarget_keyboard`). # C: O(1)
    pub fn keyboard_target(&self, source: WindowId) -> WindowId { self.focus.or(self.active).unwrap_or(source) }

    /// The window a character the display produced after a key on `source`
    /// goes to: behind a key still queued, that key's window (readdressed
    /// with it at retrieval); otherwise the window the thread's last
    /// key-down went to while it exists; otherwise the keyboard target.
    /// # C: O(N_windows + N_queued)
    pub fn display_char_target(&self, source: WindowId) -> WindowId {
        let target = self.keyboard_target(source);
        let Some(tid) = self.get(target).map(|record| record.owner_tid) else { return target; };
        let Some((_, queue)) = self.queues.iter().find(|(owner, _)| *owner == tid) else { return target; };
        if queue.messages.iter().any(|entry| entry.key.is_some()) { return target; }
        queue.key_window.filter(|id| self.get(*id).is_some_and(|record| record.owner_tid == tid)).unwrap_or(target)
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
