//! Handle inheritance into a new process's table: the parent's inheritable
//! handles land at their own values (all of them, or a named list), so a
//! value written into the child's parameters or command line names the
//! same object there; a moved table keeps every value it handed out.

use alloc::{sync::Arc, vec::Vec};
use super::{namespace, release, Entry, NtHandle, NtHandleTable, NtObject, FIRST_INDEX, HANDLE_INDEX_MASK};

/// Handle flag marking an entry a child process inherits.
pub const HANDLE_FLAG_INHERIT: u32 = 0x1;

struct Pick { index: usize, generation: u16, object: Arc<NtObject>, access: u32, flags: u32 }

impl NtHandleTable {
    /// Copy `parent`'s inheritable handles into this table at the same
    /// values: every one, or only those `list` names. A value already in
    /// use here keeps its entry. # C: O(N_parent + N_list)
    pub fn inherit_from(&self, parent: &NtHandleTable, list: Option<&[u32]>) {
        let picks: Vec<Pick> = {
            let source = parent.entries.lock();
            let pick = |index: usize, entry: &Entry| entry.object.as_ref()
                .filter(|_| entry.flags & HANDLE_FLAG_INHERIT != 0)
                .map(|object| Pick { index, generation: entry.generation, object: Arc::clone(object), access: entry.access, flags: entry.flags });
            match list {
                None => source.iter().enumerate().filter_map(|(index, entry)| pick(index, entry)).collect(),
                Some(list) => list.iter().filter_map(|raw| {
                    let (index, generation) = NtHandle::from_raw(*raw).parts()?;
                    let entry = source.get(index - FIRST_INDEX)?;
                    if entry.generation != generation { return None; }
                    pick(index - FIRST_INDEX, entry)
                }).collect(),
            }
        };
        for pick in picks { self.place(pick); }
    }

    /// Duplicate `parent`'s handle `raw` into this table at a fresh value,
    /// same access and flags. # C: O(N_handles)
    pub fn duplicate_from(&self, parent: &NtHandleTable, raw: u32) -> Option<NtHandle> {
        let handle = NtHandle::from_raw(raw);
        let object = parent.get(handle, 0)?;
        let (access, flags) = (parent.access(handle)?, parent.flags(handle)?);
        let inserted = self.insert(object, access)?;
        let _ = self.set_flags(inserted, flags);
        Some(inserted)
    }

    /// Move every entry of `seed` into this table at its own value. Values
    /// already in use here keep their entry. # C: O(N_seed)
    pub fn adopt(&self, seed: NtHandleTable) {
        let entries = core::mem::take(&mut *seed.entries.lock());
        for (index, entry) in entries.into_iter().enumerate() {
            let Some(object) = entry.object else { continue; };
            self.place_owned(Pick { index, generation: entry.generation, object, access: entry.access, flags: entry.flags });
        }
    }

    fn place(&self, pick: Pick) {
        if !namespace::retain_handle(&pick.object) { return; }
        self.place_owned(pick);
    }

    /// Install `pick` whose handle reference the caller already holds;
    /// the reference is released when its value is taken. # C: O(index)
    fn place_owned(&self, pick: Pick) {
        let placed = {
            let mut entries = self.entries.lock();
            if self.terminated.load(core::sync::atomic::Ordering::Acquire) { false }
            else if pick.index >= HANDLE_INDEX_MASK as usize || entries.try_reserve(pick.index + 1).is_err() { false } else {
                while entries.len() <= pick.index { entries.push(Entry { object: None, access: 0, flags: 0, generation: 1, retired: false }); }
                let entry = &mut entries[pick.index];
                if entry.object.is_some() || entry.retired { false } else {
                    *entry = Entry { object: Some(Arc::clone(&pick.object)), access: pick.access, flags: pick.flags, generation: pick.generation, retired: false };
                    true
                }
            }
        };
        if !placed { release(&pick.object); }
    }
}
