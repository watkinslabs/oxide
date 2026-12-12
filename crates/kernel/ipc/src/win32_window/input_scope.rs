//! Per-thread-input slice of one desktop's window state (KI-1760).
//!
//! Focus, active, capture, menu-owner and move/size windows belong to a
//! thread input, which every thread attached to it shares; threads of one
//! process that are not attached each keep their own. The slice of the input
//! a request runs as is swapped in (`enter_input`), as `process_scope` swaps
//! the process slice. Input keys are thread ids (`thread_input`); zero is the
//! empty input a request with no thread behind it runs as.
use super::*;

/// The window roles one thread input holds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct InputSlots { focus: Option<WindowId>, active: Option<WindowId>, capture: Option<WindowId>,
    menu_owner: Option<WindowId>, move_size: Option<WindowId>, pub(super) cursor: u64 }

impl InputSlots {
    /// Drop every role a removed window held. # C: O(1)
    fn forget_window(&mut self, id: WindowId) {
        for slot in [&mut self.focus, &mut self.active, &mut self.capture, &mut self.menu_owner, &mut self.move_size] {
            if *slot == Some(id) { *slot = None; }
        }
    }
}

impl WindowManager {
    /// Thread input the current request runs as; zero for none. # C: O(1)
    pub fn input_key(&self) -> u64 { self.input_key }

    /// Run the following requests as thread `tid`'s input. With no thread of
    /// the running process behind the request (`None`), the process's input
    /// that last took activation stands in for it: the input its windows see
    /// from outside. # C: O(N_links + N_inputs)
    pub fn enter_thread(&mut self, tid: Option<u64>) {
        let input = match tid { Some(tid) => self.inputs.input_of(tid), None => self.active_input() };
        self.input_thread = tid.unwrap_or(input);
        self.enter_input(input);
    }

    /// Park the running input's slice and bring `input`'s in, empty on first
    /// entry. # C: O(N_inputs)
    pub(super) fn enter_input(&mut self, input: u64) {
        // The empty input keeps nothing between requests.
        if input == self.input_key && input != 0 { return; }
        let parked = self.take_input();
        if self.input_key != 0 && parked != InputSlots::default() && self.parked_inputs.try_reserve(1).is_ok() {
            self.parked_inputs.push((self.input_key, parked));
        }
        let next = match self.parked_inputs.iter().position(|(key, _)| *key == input) {
            Some(index) => self.parked_inputs.swap_remove(index).1,
            None => InputSlots::default(),
        };
        self.put_input(next);
        self.input_key = input;
    }

    /// Discard input `input`'s slice: it was merged into another by an
    /// attach, or replaced by a fresh one by a detach. # C: O(N_inputs)
    pub(super) fn drop_input(&mut self, input: u64) {
        if input == self.input_key { let _ = self.take_input(); return; }
        self.parked_inputs.retain(|(key, _)| *key != input);
    }

    /// Clear a removed window from every parked input. # C: O(N_inputs)
    pub(super) fn forget_parked_input_window(&mut self, id: WindowId) {
        for (_, slots) in &mut self.parked_inputs { slots.forget_window(id); }
    }

    /// Whether `tid` reads the same thread input as `other`: only a window
    /// of a thread on the caller's input can take its focus, activation or
    /// capture. # C: O(N_links)
    pub fn shares_input(&self, tid: u64, other: u64) -> bool { self.inputs.input_of(tid) == self.inputs.input_of(other) }

    fn take_input(&mut self) -> InputSlots {
        InputSlots { focus: self.focus.take(), active: self.active.take(), capture: self.capture.take(),
            menu_owner: self.menu_owner.take(), move_size: self.move_size.take(), cursor: core::mem::take(&mut self.current_cursor) }
    }

    fn put_input(&mut self, slots: InputSlots) {
        self.focus = slots.focus; self.active = slots.active; self.capture = slots.capture;
        self.menu_owner = slots.menu_owner; self.move_size = slots.move_size;
        self.current_cursor = slots.cursor;
    }
}

#[cfg(test)]
#[path = "tests/input_scope.rs"]
mod tests;
