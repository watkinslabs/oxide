//! Canonical active handles and pooled unspent/completion credit accounting.
use alloc::collections::BTreeMap;
use super::JournalCredits;
use crate::MountError;

pub(crate) struct JournalHandle { pub(crate) depth: usize, remaining: JournalCredits }
#[derive(Default)]
pub(crate) struct JournalHandles {
    entries: BTreeMap<u64, JournalHandle>,
    unspent: JournalCredits,
    reserved_slots: u32,
}
impl JournalHandles {
    /// Empty handle and reservation owner. # C: O(1)
    pub(crate) fn new() -> Self { Self::default() }
    /// Active ownership, without counting detached completion reservations. # C: O(1)
    pub(crate) fn is_empty(&self) -> bool { self.entries.is_empty() }
    /// Canonical active context membership. # C: O(log active)
    pub(crate) fn contains_key(&self, context: &u64) -> bool { self.entries.contains_key(context) }
    #[cfg(test)]
    /// # C: O(1)
    pub(crate) fn len(&self) -> usize { self.entries.len() }
    #[cfg(test)]
    /// # C: O(log active contexts)
    pub(crate) fn get(&self, context: &u64) -> Option<&JournalHandle> { self.entries.get(context) }
    /// Total unused active grants. Detached reservations are held in log slots. # C: O(1)
    pub(in crate::mount) fn demand(&self) -> JournalCredits { self.unspent }
    pub(in crate::mount) fn reservations(&self) -> u32 { self.reserved_slots }
    pub(in crate::mount) fn retain(&mut self, context: u64) -> usize {
        let handle = self.entries.get_mut(&context).expect("retained active journal handle");
        handle.depth += 1;
        handle.depth
    }
    pub(in crate::mount) fn grant(&mut self, context: u64, credits: JournalCredits) {
        pmm::kassert!(!self.entries.contains_key(&context), "new journal grant has an active context");
        self.unspent = self.unspent.checked_add(credits).expect("admitted journal grant overflow");
        self.entries.insert(context, JournalHandle { depth: 1, remaining: credits });
    }
    pub(in crate::mount) fn extend(&mut self, context: u64, extra: JournalCredits) -> Result<(), MountError> {
        let handle = self.entries.get_mut(&context).ok_or(MountError::BadBlock)?;
        let remaining = handle.remaining.checked_add(extra)?;
        let unspent = self.unspent.checked_add(extra)?;
        handle.remaining = remaining;
        self.unspent = unspent;
        Ok(())
    }
    pub(in crate::mount) fn consume(&mut self, context: u64, used: JournalCredits) -> Result<(), MountError> {
        let handle = self.entries.get_mut(&context).ok_or(MountError::BadBlock)?;
        let remaining = handle.remaining.checked_sub(used).ok_or(MountError::NoSpace)?;
        let unspent = self.unspent.checked_sub(used).expect("active journal demand underflow");
        handle.remaining = remaining;
        self.unspent = unspent;
        Ok(())
    }
    pub(in crate::mount) fn stop(&mut self, context: u64, depth: usize) -> bool {
        let handle = self.entries.get_mut(&context).expect("stopped journal handle lost its owner");
        pmm::kassert!(handle.depth == depth, "journal scopes must stop in reverse nesting order");
        handle.depth -= 1;
        if handle.depth != 0 { return false; }
        let handle = self.entries.remove(&context).unwrap();
        self.unspent = self.unspent.checked_sub(handle.remaining).expect("journal stop demand underflow");
        true
    }
    pub(in crate::mount) fn reserve(&mut self, slots: u32) -> Result<(), MountError> {
        self.reserved_slots = self.reserved_slots.checked_add(slots).ok_or(MountError::NoSpace)?;
        Ok(())
    }
    pub(in crate::mount) fn unreserve(&mut self, slots: u32) {
        self.reserved_slots = self.reserved_slots.checked_sub(slots).expect("completion reservation underflow");
    }
    pub(in crate::mount) fn activate(&mut self, context: u64, credits: JournalCredits, slots: u32) -> (bool, usize) {
        self.unreserve(slots);
        if self.entries.contains_key(&context) {
            self.extend(context, credits).expect("reserved journal activation overflow");
            (false, self.retain(context))
        } else { self.grant(context, credits); (true, 1) }
    }
}
