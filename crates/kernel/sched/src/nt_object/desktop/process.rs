//! Process default desktop membership and the desktop's attached-process count.
//!
//! A desktop is in use while any process is attached to it: attachment counts
//! one user, final process detach (or a group dropped while still attached)
//! releases it. Not `Clone`: a copy would count a user nobody releases.
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use super::{NtDesktop, ThreadDesktop};
use super::super::NtObject;

pub struct ProcessDesktop { selected: ThreadDesktop }

fn payload(object: &Arc<NtObject>) -> Option<Arc<NtDesktop>> { object.desktop() }

impl ProcessDesktop {
    /// Unattached process. # C: O(1)
    pub const fn new() -> Self { Self { selected: ThreadDesktop::new() } }
    /// # C: O(1)
    pub fn object(&self) -> Option<Arc<NtObject>> { self.selected.object() }
    /// Snapshot for child-thread or child-process default inheritance. # C: O(1)
    pub fn selected(&self) -> ThreadDesktop { self.selected.clone() }
    /// First default attachment counts one desktop user and cancels a pending
    /// desktop close; an existing default is never overwritten. # C: O(1)
    pub fn inherit_default(&mut self, selected: &ThreadDesktop) {
        if self.selected.object().is_some() { return; }
        self.selected.inherit_default(selected);
        if let Some(desktop) = self.selected.object().as_ref().and_then(payload) { desktop.users.fetch_add(1, Ordering::AcqRel); desktop.user_joined(); }
    }
    /// Final process detach: the desktop left and whether this was its last
    /// attached process. # C: O(1)
    pub fn detach(&mut self) -> Option<(Arc<NtObject>, bool)> {
        let object = self.selected.detach()?;
        let last = payload(&object).is_some_and(|d| d.users.fetch_sub(1, Ordering::AcqRel) == 1);
        Some((object, last))
    }
}

impl Default for ProcessDesktop { fn default() -> Self { Self::new() } }
impl Drop for ProcessDesktop { fn drop(&mut self) { let _ = self.detach(); } }
