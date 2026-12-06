//! The system-wide user atom table: window message names, property names
//! and window class names.
use alloc::vec::Vec;
use super::same_name;

pub(super) const USER_ATOM_BASE: u16 = 0xc000;
pub(super) const USER_ATOM_CAPACITY: usize = 0x4000;
pub(super) const USER_ATOM_MAX_LENGTH: usize = 255;

/// System-wide string atoms: window message names, property names and window
/// class names all draw from this one table, as `NtUserGetAtomName` reads it.
pub(super) struct AtomName { pub(super) name: Vec<u16>, pub(super) permanent: bool, pub(super) property_refs: usize, pub(super) class_refs: usize }

pub struct UserAtomTable { pub(super) names: Vec<Option<AtomName>> }

impl UserAtomTable {
    /// Create an empty system-wide user atom table. # C: O(1)
    pub const fn new() -> Self { Self { names: Vec::new() } }

    /// Add one message name or return its existing atom. # C: O(N_atoms * N_name)
    pub fn register(&mut self, name: &[u16]) -> Option<u16> {
        if name.is_empty() || name.len() > USER_ATOM_MAX_LENGTH { return None; }
        if let Some(index) = self.names.iter().position(|entry| entry.as_ref().is_some_and(|entry| same_name(&entry.name, name))) {
            self.names[index].as_mut().unwrap().permanent = true;
            return USER_ATOM_BASE.checked_add(index as u16 + 1);
        }
        let index = self.names.iter().position(Option::is_none).unwrap_or(self.names.len());
        if index >= USER_ATOM_CAPACITY - 1 { return None; }
        let entry = Some(AtomName { name: name.to_vec(), permanent: true, property_refs: 0, class_refs: 0 });
        if index == self.names.len() { self.names.push(entry); } else { self.names[index] = entry; }
        USER_ATOM_BASE.checked_add(index as u16 + 1)
    }

    /// The atom a name already holds, without adding one: a class name
    /// another process registered resolves here (FindWindow). # C: O(N_atoms * N_name)
    pub fn find(&self, name: &[u16]) -> Option<u16> {
        let index = self.names.iter().position(|entry| entry.as_ref().is_some_and(|entry| same_name(&entry.name, name)))?;
        USER_ATOM_BASE.checked_add(index as u16 + 1)
    }

    /// Name of one string atom, absent when nothing holds that slot.
    /// # C: O(1)
    pub fn name(&self, atom: u16) -> Option<&[u16]> {
        let index = atom.checked_sub(USER_ATOM_BASE)?.checked_sub(1)? as usize;
        self.names.get(index)?.as_ref().map(|entry| entry.name.as_slice())
    }

    /// Whether one value can name a string atom at all. # C: O(1)
    pub const fn is_string_atom(atom: u16) -> bool { atom > USER_ATOM_BASE }
}

impl Default for UserAtomTable { fn default() -> Self { Self::new() } }
