//! Handle-list building, class/title search and reparenting.
use super::*;

/// What one handle-list request enumerates.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct HwndListFilter {
    /// Window whose children or siblings are listed; none lists top-level windows.
    pub window: Option<WindowId>,
    /// List descendants recursively rather than siblings from `window` onward.
    pub children: bool,
    /// Only windows owned by this thread; zero admits every thread.
    pub thread: u64,
}

impl WindowManager {
    /// Build the handle list one enumeration request names. Sibling order runs
    /// top of the z-order first, matching the order the search and hit-test
    /// walks use. # C: O(N_windows²)
    pub fn hwnd_list(&self, filter: HwndListFilter) -> Vec<WindowId> {
        let mut found = Vec::new();
        match (filter.window, filter.children) {
            (None, _) => for id in self.siblings_top_first(None) { self.append_hwnd(&mut found, id, filter.thread); },
            // The message-only top window parents the message-only windows.
            (Some(window), true) if self.get(window).is_some_and(|record| record.message_root) => {
                for id in self.message_windows().into_iter().rev() { self.append_hwnd(&mut found, id, filter.thread); self.append_descendants(&mut found, id, filter.thread); }
            }
            (Some(window), true) => self.append_descendants(&mut found, window, filter.thread),
            (Some(window), false) => {
                if self.get(window).is_none() { return found; }
                let siblings = self.sibling_set_top_first(window);
                let start = siblings.iter().position(|sibling| *sibling == window).unwrap_or(siblings.len());
                for id in &siblings[start..] { self.append_hwnd(&mut found, *id, filter.thread); }
            }
        }
        found
    }

    /// The desktop window's children: its top-level windows, with their
    /// descendants after each when `recursive`. # C: O(N_windows²)
    pub fn top_level_list(&self, recursive: bool, thread: u64) -> Vec<WindowId> {
        let mut found = Vec::new();
        for id in self.siblings_top_first(None) {
            self.append_hwnd(&mut found, id, thread);
            if recursive { self.append_descendants(&mut found, id, thread); }
        }
        found
    }

    fn append_hwnd(&self, found: &mut Vec<WindowId>, id: WindowId, thread: u64) {
        if thread != 0 && !self.get(id).is_some_and(|record| record.owner_tid == thread) { return; }
        if found.try_reserve(1).is_err() { return; }
        found.push(id);
    }

    fn append_descendants(&self, found: &mut Vec<WindowId>, window: WindowId, thread: u64) {
        for child in self.siblings_top_first(Some(window)) {
            self.append_hwnd(found, child, thread);
            self.append_descendants(found, child, thread);
        }
    }

    /// FindWindowEx: the first sibling after `after` whose class base atom and
    /// title both match, the title without regard to case. A class atom of zero
    /// matches any class; a title of none matches any title, and an empty
    /// title matches only a window whose text is empty. # C: O(N_windows² + N_title)
    pub fn find_child(&self, parent: Option<WindowId>, after: Option<WindowId>, class_atom: u16,
        title: Option<&[u16]>) -> Option<WindowId> {
        self.find_in(self.siblings_top_first(parent), after, class_atom, title)
    }

    /// FindWindowEx under HWND_MESSAGE: the same search over the message-only
    /// windows. # C: O(N_windows² + N_title)
    pub fn find_message_window(&self, after: Option<WindowId>, class_atom: u16, title: Option<&[u16]>) -> Option<WindowId> {
        let mut siblings = self.message_windows();
        siblings.reverse();
        self.find_in(siblings, after, class_atom, title)
    }

    fn find_in(&self, siblings: Vec<WindowId>, after: Option<WindowId>, class_atom: u16, title: Option<&[u16]>) -> Option<WindowId> {
        let start = match after {
            None => 0,
            // `after` must be one of these siblings, or nothing is found.
            Some(child) => siblings.iter().position(|sibling| *sibling == child)? + 1,
        };
        siblings[start..].iter().copied().find(|id| {
            let Some(record) = self.get(*id) else { return false };
            // A window answers to its class's base atom, which a versioned
            // class keeps beside the atom of its full name.
            let base = self.window_class(*id).map(|class| class.info_atom).or(record.class_atom);
            if class_atom != 0 && base != Some(class_atom) { return false; }
            match title {
                None => true,
                // Titles compare without regard to case.
                Some(title) => super::super::same_name(self.text(*id).unwrap_or(&[]), title),
            }
        })
    }

    /// SetParent: move one window under a new parent, answering the parent it
    /// left (`parent_or_root`). None or the desktop window makes it a
    /// top-level window, the message-only top window a message-only one. A
    /// root cannot move, a window cannot become a descendant of itself, and
    /// the caller's own thread must own it. # C: O(N_windows²)
    pub fn set_parent(&mut self, tid: u64, id: WindowId, parent: Option<WindowId>)
        -> Result<Option<WindowId>, WindowError> {
        let record = self.get(id).ok_or(WindowError::NoSuchWindow)?;
        if record.is_root() { return Err(WindowError::InvalidParameter); }
        if record.owner_tid != tid { return Err(WindowError::WrongThread); }
        let (target, message) = match parent {
            None => (None, false),
            Some(parent) => {
                let named = self.get(parent).ok_or(WindowError::InvalidParent)?;
                if named.desktop_root { (None, false) }
                else if named.message_root { (None, true) }
                else if parent == id || self.is_child(id, parent) { return Err(WindowError::InvalidParent); }
                else { (Some(parent), false) }
            }
        };
        let old = self.parent_or_root(id);
        if record.parent == target && record.message_only == message { return Ok(old); }
        self.reparent(id, target)?;
        let entry = &mut self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?.1;
        entry.message_only = message;
        Ok(old)
    }

    /// Move one window's tree entry under a new parent and place it at the top
    /// of its new siblings, the position a reparented window takes.
    /// # C: O(N_windows)
    fn reparent(&mut self, id: WindowId, parent: Option<WindowId>) -> Result<(), WindowError> {
        let index = self.windows.iter().position(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?;
        let mut entry = self.windows.remove(index);
        entry.1.parent = parent;
        let slot = self.windows.iter().rposition(|(_, record)| record.parent == parent)
            .map_or(self.windows.len(), |last| last + 1);
        self.windows.insert(slot, entry);
        Ok(())
    }
}
