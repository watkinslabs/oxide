use alloc::vec::Vec;
use crate::{dir, Inode, Mount, MountError};

pub(crate) struct DirReplacement<'a> {
    pub(crate) parent: u32,
    pub(crate) name: &'a [u8],
    pub(crate) expected: u32,
    /// Zero removes this name; nonzero rewrites its existing inode/type.
    pub(crate) inode: u32,
    pub(crate) file_type: u8,
}

struct PreparedEntry {
    parent: Inode,
    offset: u64,
    inline: bool,
    dx_root: bool,
}

/// Prepared locations, never independent authoritative byte snapshots.
/// Callers may append inode/orphan ranges to one canonical metadata mutation.
pub(crate) struct PreparedDirEdits<'m, 'e> {
    mount: &'m Mount,
    edits: &'e [DirReplacement<'e>],
    entries: Vec<PreparedEntry>,
    ranges: Vec<(u64, usize)>,
}

impl PreparedDirEdits<'_, '_> {
    /// Canonical byte ranges to include in the caller's prepared publication.
    /// # C: O(1)
    pub(crate) fn ranges(&self) -> &[(u64, usize)] { &self.ranges }

    /// Modify one range obtained from the canonical owner under buffer locks.
    /// # C: O(directory block or inline inode)
    pub(crate) fn apply(&self, index: usize, bytes: &mut [u8]) -> Result<(), MountError> {
        let entry = self.entries.get(index).ok_or(MountError::BadBlock)?;

        let edit = &self.edits[index];
        if entry.inline {
            super::super::inline::replace_inline_dir_entry(self.mount, &entry.parent, bytes,
                edit.name, edit.expected, edit.inode, edit.file_type)?;
            crate::csum::stamp_inode_csum(&self.mount.sb, entry.parent.ino, bytes);
        } else {
            let valid = if entry.dx_root {
                crate::csum::verify_dx_tail(&self.mount.sb, entry.parent.ino, entry.parent.generation, bytes, 0x20)
            } else { crate::csum::verify_dirent_tail(&self.mount.sb, entry.parent.ino, entry.parent.generation, bytes) };
            if !valid { return Err(MountError::BadChecksum); }
            let usable = if entry.dx_root { bytes.len() } else { crate::csum::dir_usable_len(&self.mount.sb, bytes.len()) };
            dir::replace_matching(&mut bytes[..usable], edit.expected, edit.inode, edit.file_type,
                |name| self.mount.names_equal(&entry.parent, name, edit.name)).map_err(MountError::Dir)?;
            if entry.dx_root {
                crate::csum::stamp_dx_tail(&self.mount.sb, entry.parent.ino, entry.parent.generation, bytes, 0x20);
            } else { crate::csum::stamp_dirent_tail(&self.mount.sb, entry.parent.ino, entry.parent.generation, bytes); }
        }
        Ok(())
    }
}

impl Mount {
    /// Locate existing names without publishing any mutation. Caller retains
    /// namespace inode locks until its prepared metadata publication completes.
    /// # C: O(directory blocks + edits)
    pub(crate) fn prepare_dir_entries<'m, 'e>(&'m self, edits: &'e [DirReplacement<'e>])
        -> Result<PreparedDirEdits<'m, 'e>, MountError>
    {
        let bs = u64::from(self.sb.block_size);
        let mut prepared = Vec::with_capacity(edits.len());
        for edit in edits {
            let parent = self.read_inode(edit.parent)?;
            if !parent.is_dir() { return Err(MountError::NotDir); }
            let inline = parent.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0;
            let mut dx_root = false;
            let offset = if inline {
                if super::super::inline::lookup_inline_dir(self, &parent, edit.name)? != Some(edit.expected) {
                    return Err(MountError::NotFound);
                }
                self.read_inode_bytes(parent.ino)?.1
            } else {
                let mut found = None;
                for logical in 0..parent.size.div_ceil(bs) {
                    let logical = u32::try_from(logical).map_err(|_| MountError::BadBlock)?;
                    let bytes = self.read_file_block_meta_shared(&parent, logical)?;
                    let mut matching = None;
                    dir::iter_active(&bytes, |entry| {
                        if self.names_equal(&parent, entry.name, edit.name) { matching = Some(entry.inode); false }
                        else { true }
                    }).map_err(MountError::Dir)?;
                    if let Some(ino) = matching {
                        if ino != edit.expected { return Err(MountError::NotFound); }
                        dx_root = logical == 0 && parent.i_flags & crate::EXT4_INDEX_FL != 0;
                        found = Some(self.resolve_pblock(&parent, logical)? * bs);
                        break;
                    }
                }
                found.ok_or(MountError::NotFound)?
            };
            prepared.push(PreparedEntry { parent, offset, inline, dx_root });
        }
        let ranges: Vec<_> = prepared.iter().map(|entry| {
            (entry.offset, if entry.inline { self.sb.inode_size as usize } else { bs as usize })
        }).collect();
        Ok(PreparedDirEdits { mount: self, edits, entries: prepared, ranges })
    }

    /// Publish replacements/removals once, composing edits to a shared leaf.
    /// Caller holds namespace inode locks. # C: O(directory blocks + edits)
    pub(crate) fn replace_dir_entries(&self, edits: &[DirReplacement<'_>]) -> Result<(), MountError> {
        let prepared = self.prepare_dir_entries(edits)?;
        self.metadata_modify_ranges(prepared.ranges(), |index, bytes| prepared.apply(index, bytes))
    }
}
