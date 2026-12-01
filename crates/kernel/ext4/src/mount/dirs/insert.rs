use crate::{dir, Inode, Mount, MountError};

/// One insertion location after any independently valid capacity growth.
/// Current bytes are supplied only by the canonical metadata publication.
pub(crate) struct PreparedDirInsert<'m, 'n> {
    mount: &'m Mount,
    parent: Inode,
    name: &'n [u8],
    child: u32,
    file_type: u8,
    inline: bool,
    ranges: [(u64, usize); 1],
}

impl PreparedDirInsert<'_, '_> {
    /// Byte ranges to compose with other namespace metadata. # C: O(1)
    pub(crate) fn ranges(&self) -> &[(u64, usize)] { &self.ranges }

    /// Apply insertion to current guarded bytes. # C: O(directory block)
    pub(crate) fn apply(&self, index: usize, bytes: &mut [u8]) -> Result<(), MountError> {
        if index != 0 { return Err(MountError::BadBlock); }
        if self.inline {
            super::super::inline::insert_inline_dir_entry(self.mount, &self.parent, bytes,
                self.child, self.file_type, self.name)?;
            #[cfg(not(target_os = "oxide-kernel"))]
            self.mount.check_inode_write_for_tests(self.parent.ino)?;
            crate::csum::stamp_inode_csum(&self.mount.sb, self.parent.ino, bytes);
        } else {
            if !crate::csum::verify_dirent_tail(&self.mount.sb, self.parent.ino, self.parent.generation, bytes) {
                return Err(MountError::BadChecksum);
            }
            let usable = crate::csum::dir_usable_len(&self.mount.sb, bytes.len());
            dir::insert_matching(&mut bytes[..usable], self.child, self.file_type, self.name,
                |entry| self.mount.names_equal(&self.parent, entry, self.name)).map_err(MountError::Dir)?;
            crate::csum::stamp_dirent_tail(&self.mount.sb, self.parent.ino, self.parent.generation, bytes);
        }
        Ok(())
    }
}

impl Mount {
    /// Prepare a leaf location selected by the directory's canonical lookup.
    /// # C: O(extent depth)
    pub(crate) fn prepare_dir_leaf_insert<'m, 'n>(&'m self, parent: &Inode, logical: u32,
        name: &'n [u8], child: u32, file_type: u8) -> Result<PreparedDirInsert<'m, 'n>, MountError>
    {
        let bs = u64::from(self.sb.block_size);
        let physical = self.resolve_pblock(parent, logical)?;
        Ok(PreparedDirInsert { mount: self, parent: *parent, name, child, file_type, inline: false,
            ranges: [(physical * bs, bs as usize)] })
    }

    pub(super) fn prepare_inline_dir_insert<'m, 'n>(&'m self, parent: &Inode, child: u32, file_type: u8,
        name: &'n [u8]) -> Result<PreparedDirInsert<'m, 'n>, MountError>
    {
        let (mut bytes, offset) = self.read_inode_bytes(parent.ino)?;
        super::super::inline::insert_inline_dir_entry(self, parent, &mut bytes, child, file_type, name)?;
        Ok(PreparedDirInsert { mount: self, parent: *parent, name, child, file_type, inline: true,
            ranges: [(offset, self.sb.inode_size as usize)] })
    }

    /// Generic create/mkdir publication; compound namespace mutations compose
    /// this same prepared location with their own inode/orphan ranges.
    /// # C: O(directory block + inode_size)
    pub(super) fn publish_dir_insert(&self, prepared: &PreparedDirInsert<'_, '_>, parent_link: bool)
        -> Result<(), MountError>
    {
        let mut ranges = prepared.ranges().to_vec();
        if parent_link { ranges.push((self.inode_byte_offset(prepared.parent.ino)?, self.sb.inode_size as usize)); }
        self.metadata_modify_ranges(&ranges, |index, bytes| {
            if index == 0 { prepared.apply(index, bytes) }
            else { self.modify_inode_nlink(prepared.parent.ino, bytes, 1, None).map(|_| ()) }
        })?;
        if prepared.inline || parent_link { self.mark_inode_dirty(prepared.parent.ino, false); }
        Ok(())
    }
}
