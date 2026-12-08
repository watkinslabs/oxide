//! Which window a queued keyboard message is for. The display hands keys to a
//! thread's queue in arrival order; the window each one reaches is the input
//! focus when the thread retrieves it, so keys typed ahead of a focus change
//! (a dialog mnemonic, Tab) reach the control that change selected. With no
//! focus the active window takes it as a system key. A key's character is
//! posted by TranslateMessage to the window the retrieved key went to.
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

    /// Address every keyboard message still queued for `tid` to the window
    /// its input reaches now. With no such window, a key whose window is gone
    /// is dropped and still updates the thread's key state.
    /// # C: O(N_queued * N_windows)
    pub(super) fn retarget_keyboard(&mut self, tid: u64) {
        let owner = self.keyboard_owner(tid);
        let Some(index) = self.queues.iter().position(|(id, _)| *id == tid) else { return; };
        let dead: Vec<bool> = self.queues[index].1.messages.iter()
            .map(|entry| entry.message.hwnd.is_some_and(|id| self.get(id).is_none())).collect();
        let queue = &mut self.queues[index].1;
        let pending = core::mem::take(&mut queue.messages);
        for (mut entry, gone) in pending.into_iter().zip(dead) {
            if let Some(transition) = entry.key {
                match owner {
                    Some((target, system)) => {
                        entry.message.hwnd = Some(target);
                        if system && (WM_KEYDOWN..WM_SYSKEYDOWN).contains(&entry.message.message) {
                            entry.message.message += WM_SYSKEYDOWN - WM_KEYDOWN;
                        }
                    }
                    None if gone => { queue.keyboard.apply(transition, false); continue; }
                    None => {}
                }
            }
            queue.messages.push_back(entry);
        }
        // A key now addressed to another window may satisfy a filtered wait.
        if queue.messages.iter().any(|entry| entry.key.is_some()) { queue.signal(super::queue_status::QS_KEY); }
    }
}

#[cfg(test)]
#[path = "tests/key_target.rs"]
mod tests;
