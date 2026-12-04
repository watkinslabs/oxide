use crate::mount::{Mount, MountError};

use alloc::vec::Vec;
use super::{BLOCK_HDR_LEN, EXT4_GOOD_OLD_INODE_SIZE, EXT4_XATTR_MAGIC, collect_ea_inode_refs};

#[derive(Clone, Copy)]
enum EaSource { Inode(u32), Block(u64) }

fn first_ea_reference(bytes: &[u8], mut off: usize, end: usize) -> Result<Option<(usize, u32, u32)>, MountError> {
    while off + 4 <= end {
        if bytes[off..off + 4] == [0; 4] { return Ok(None); }
        let header = bytes.get(off..off + super::ENTRY_HDR_LEN).ok_or(MountError::BadBlock)?;
        let next = off.checked_add(super::xattr_entry_len(header[0] as usize)).ok_or(MountError::BadBlock)?;
        if next > end { return Err(MountError::BadBlock); }
        let ino = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let size = u32::from_le_bytes(header[8..12].try_into().unwrap());
        if ino != 0 { return Ok(Some((off, ino, size))); }
        off = next;
    }
    Err(MountError::BadBlock)
}

pub(super) enum NewXattrBlock<'a> {
    Write(u64, &'a [u8]),
    Share(&'a super::cache::CacheLease),
}

impl NewXattrBlock<'_> {
    pub(super) fn block(&self) -> u64 {
        match self { Self::Write(block, _) => *block, Self::Share(lease) => lease.id() }
    }

    pub(super) fn prepare(&self, mount: &Mount, bytes: &mut [u8]) -> Result<(), MountError> {
        match self {
            Self::Write(_, image) => bytes.copy_from_slice(image),
            Self::Share(_) => {
                let refs = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
                if refs == 0 || refs == u32::MAX { return Err(MountError::BadBlock); }
                bytes[4..8].copy_from_slice(&(refs + 1).to_le_bytes());
                crate::csum::stamp_xattr_block_csum(&mount.sb, self.block(), bytes);
            }
        }
        Ok(())
    }
}

impl Mount {
    /// Patch only xattr-owned fields onto the guarded current inode image.
    pub(super) fn project_xattr_inode(&self, ino: u32, current: &mut [u8], target: &[u8], old: u64, new: u64) -> Result<(), MountError> {
        #[cfg(not(target_os = "oxide-kernel"))]
        self.check_inode_write_for_tests(ino)?;
        let sectors = crate::inode::i_blocks(current, &self.sb)?;
        let delta = i128::from(new) - i128::from(old);
        let updated = u64::try_from(i128::from(sectors) + delta).map_err(|_| MountError::BadBlock)?;
        crate::inode::set_i_blocks(current, &self.sb, updated)?;
        current[0x68..0x6c].copy_from_slice(&target[0x68..0x6c]);
        current[0x76..0x78].copy_from_slice(&target[0x76..0x78]);
        let extra = Self::extra_isize_of(target, target.len());
        if extra != 0 {
            current[0x80..0x82].copy_from_slice(&target[0x80..0x82]);
            let hdr = EXT4_GOOD_OLD_INODE_SIZE + extra;
            current[hdr..].copy_from_slice(&target[hdr..]);
        }
        crate::csum::stamp_inode_csum(&self.sb, ino, current);
        Ok(())
    }
    /// Collect references only from a recognized in-inode xattr area. # C: O(entries)
    pub(super) fn collect_ibody_ea_refs(&self, raw: &[u8], refs: &mut Vec<u32>) {
        let extra = Self::extra_isize_of(raw, raw.len());
        let hdr = EXT4_GOOD_OLD_INODE_SIZE + extra;
        if extra != 0 && raw.get(hdr..hdr + 4) == Some(&EXT4_XATTR_MAGIC.to_le_bytes()) {
            collect_ea_inode_refs(raw, hdr + 4, raw.len(), refs);
        }
    }

    /// Retained xattr sectors include the external block and every value
    /// reference charged to this inode. Data truncation must preserve them.
    /// # C: O(xattr entries + referenced EA inode reads)
    pub(crate) fn xattr_sectors(&self, raw: &[u8]) -> Result<u32, MountError> {
        let mut refs = Vec::new();
        self.collect_ibody_ea_refs(raw, &mut refs);
        let block = Self::file_acl_of(raw);
        let mut sectors = 0u32;
        if block != 0 {
            sectors = u32::try_from(self.sb.sectors_per_cluster()).map_err(|_| MountError::BadBlock)?;
            let image = self.read_metadata_block(block)?;
            collect_ea_inode_refs(&image, BLOCK_HDR_LEN, image.len(), &mut refs);
        }
        for ino in refs {
            sectors = sectors.checked_add(self.ea_inode_sectors(ino)?).ok_or(MountError::BadBlock)?;
        }
        Ok(sectors)
    }

    /// Clear each source pointer with its value-reference decrement. A later
    /// reclaim failure leaves the value inode on the existing recovery chain.
    fn release_ea_entries(&self, source: EaSource, parent: u32) -> Result<(), MountError> {
        loop {
            let (image, offset, first) = match source {
                EaSource::Inode(ino) => {
                    let (raw, off) = self.read_inode_bytes(ino)?;
                    let extra = Self::extra_isize_of(&raw, raw.len());
                    let hdr = EXT4_GOOD_OLD_INODE_SIZE + extra;
                    if extra == 0 || raw.get(hdr..hdr + 4) != Some(&EXT4_XATTR_MAGIC.to_le_bytes()) { return Ok(()); }
                    (raw, off, hdr + 4)
                }
                EaSource::Block(block) => (self.read_metadata_block(block)?, block * u64::from(self.sb.block_size), BLOCK_HDR_LEN),
            };
            let Some((entry, ea, size)) = first_ea_reference(&image, first, image.len())? else { return Ok(()); };
            let (raw, parent_off) = self.read_inode_bytes(parent)?;
            let old = crate::inode::i_blocks(&raw, &self.sb)?;
            let value_sectors = self.sb.cluster_sectors_for_bytes(u64::from(size))
                .and_then(|sectors| u32::try_from(sectors).ok()).ok_or(MountError::BadBlock)?;
            let sectors = old.checked_sub(u64::from(value_sectors)).ok_or(MountError::BadBlock)?;
            self.account_i_blocks_delta64(parent, old, sectors)?;
            let account_ref = matches!(source, EaSource::Inode(_));
            if account_ref {
                if let Err(error) = self.account_ea_inode_refs(parent, 1, 0) {
                    return Err(self.rollback_i_blocks_delta64(parent, sectors, old, error));
                }
            }
            let mut ranges = alloc::vec![(offset, image.len())];
            if matches!(source, EaSource::Block(_)) { ranges.push((parent_off, self.sb.inode_size as usize)); }
            let result = self.detach_ea_inode_reference(ea, &ranges, |index, bytes| {
                if index == 0 {
                    if u32::from_le_bytes(bytes[entry + 4..entry + 8].try_into().unwrap()) != ea { return Err(MountError::BadBlock); }
                    bytes[entry + 4..entry + 12].fill(0);
                    match source {
                        EaSource::Inode(ino) => {
                            #[cfg(not(target_os = "oxide-kernel"))]
                            self.check_inode_write_for_tests(ino)?;
                            crate::inode::set_i_blocks(bytes, &self.sb, sectors)?;
                            crate::csum::stamp_inode_csum(&self.sb, ino, bytes);
                        }
                        EaSource::Block(block) => crate::csum::stamp_xattr_block_csum(&self.sb, block, bytes),
                    }
                } else {
                    #[cfg(not(target_os = "oxide-kernel"))]
                    self.check_inode_write_for_tests(parent)?;
                    crate::inode::set_i_blocks(bytes, &self.sb, sectors)?;
                    crate::csum::stamp_inode_csum(&self.sb, parent, bytes);
                }
                Ok(())
            });
            let last = match result {
                Ok(last) => last,
                Err(error) => {
                    let error = if account_ref { match self.account_ea_inode_refs(parent, 0, 1) {
                        Ok(()) => error, Err(rollback) => rollback,
                    }} else { error };
                    return Err(self.rollback_i_blocks_delta64(parent, sectors, old, error));
                }
            };
            self.mark_inode_dirty(parent, false);
            if last { self.reclaim_detached_ea_inode(ea)?; }
        }
    }

    /// Publish the prepared inode and optional new external storage with the
    /// old reference's retirement, using one canonical metadata owner.
    pub(super) fn publish_xattr_storage(&self, ino: u32, replacement: &[u8],
        external: Option<NewXattrBlock<'_>>, old_block: Option<u64>) -> Result<(), MountError>
    {
        if let Some(old) = old_block { return self.release_xattr_block_with_inode(ino, old, replacement, external); }
        let (current, offset) = self.read_inode_bytes(ino)?;
        let old = crate::inode::i_blocks(&current, &self.sb)?;
        let new = crate::inode::i_blocks(replacement, &self.sb)?;
        self.account_i_blocks_delta64(ino, old, new)?;
        let mut target = replacement.to_vec();
        crate::csum::stamp_inode_csum(&self.sb, ino, &mut target);
        let mut ranges = Vec::with_capacity(2);
        if let Some(storage) = external.as_ref() { ranges.push((storage.block() * u64::from(self.sb.block_size), self.sb.block_size as usize)); }
        ranges.push((offset, self.sb.inode_size as usize));
        let result = self.metadata_modify_ranges(&ranges, |index, bytes| {
            if let Some(storage) = external.as_ref().filter(|_| index == 0) { storage.prepare(self, bytes)?; }
            else {
                self.project_xattr_inode(ino, bytes, &target, old, new)?;
            }
            Ok(())
        });
        if let Err(error) = result { return Err(self.rollback_i_blocks_delta64(ino, new, old, error)); }
        self.mark_inode_dirty(ino, false);
        Ok(())
    }

    /// Retire the old block and publish the replacement inode together. Shared
    /// block references and physical free decisions use current guarded bytes.
    fn release_xattr_block_with_inode(&self, ino: u32, block: u64, replacement: &[u8], external: Option<NewXattrBlock<'_>>) -> Result<(), MountError> {
        let inode_off = self.inode_byte_offset(ino)?;
        let mut target = replacement.to_vec();
        crate::csum::stamp_inode_csum(&self.sb, ino, &mut target);
        let original = self.read_metadata_block(block)?;
        let mut quota_values = Vec::new();
        collect_ea_inode_refs(&original, BLOCK_HDR_LEN, original.len(), &mut quota_values);
        let quota_refs = quota_values.len() as u64;
        loop {
            let decision = core::cell::Cell::new(Some(false));
            let waiting = core::cell::RefCell::new(None);
            let need_values = core::cell::Cell::new(false);
            let (current, _) = self.read_inode_bytes(ino)?;
            let old = crate::inode::i_blocks(&current, &self.sb)?;
            let new = crate::inode::i_blocks(&target, &self.sb)?;
            self.account_i_blocks_delta64(ino, old, new)?;
            if let Err(error) = self.account_ea_inode_refs(ino, quota_refs, 0) {
                return Err(self.rollback_i_blocks_delta64(ino, new, old, error));
            }
            let mut ranges = alloc::vec![(block * u64::from(self.sb.block_size), self.sb.block_size as usize)];
            if let Some(storage) = external.as_ref() { ranges.push((storage.block() * u64::from(self.sb.block_size), self.sb.block_size as usize)); }
            ranges.push((inode_off, self.sb.inode_size as usize));
            let published = self.free_block_with_metadata_if(block, &ranges, |index, bytes| {
                if index != 0 {
                    if decision.get().is_none() { return Ok(()); }
                    if let Some(storage) = external.as_ref().filter(|_| index == 1) { storage.prepare(self, bytes)?; }
                    else {
                        self.project_xattr_inode(ino, bytes, &target, old, new)?;
                    }
                    return Ok(());
                }
                let refs = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
                if refs == 0 { return Err(MountError::BadBlock); }
                if refs > 1 {
                    bytes[4..8].copy_from_slice(&(refs - 1).to_le_bytes());
                    crate::csum::stamp_xattr_block_csum(&self.sb, block, bytes);
                    decision.set(Some(false));
                    return Ok(());
                }
                if let Some(entry) = self.xattr_cache_remove(block, bytes).filter(|entry| !entry.unused()) {
                    *waiting.borrow_mut() = Some(entry);
                    decision.set(None);
                } else if first_ea_reference(bytes, BLOCK_HDR_LEN, bytes.len())?.is_some() {
                    need_values.set(true);
                    decision.set(None);
                } else {
                    bytes[4..8].fill(0);
                    decision.set(Some(true));
                }
                Ok(())
            }, || decision.get());
            match published {
                Err(error) => {
                    let error = match self.account_ea_inode_refs(ino, 0, quota_refs) {
                        Ok(()) => error, Err(rollback) => rollback,
                    };
                    return Err(self.rollback_i_blocks_delta64(ino, new, old, error));
                }
                Ok(true) => { self.mark_inode_dirty(ino, false); return Ok(()); }
                Ok(false) => {
                    self.account_ea_inode_refs(ino, 0, quota_refs)?;
                    self.account_i_blocks_delta64(ino, new, old)?;
                    if let Some(entry) = waiting.borrow_mut().take() { entry.wait_unused(); }
                    else if need_values.get() { self.release_ea_entries(EaSource::Block(block), ino)?; }
                    else { return Err(MountError::BadBlock); }
                }
            }
        }
    }

    /// Remove xattr references before the final inode owner frees its slot.
    /// Source retirement and value refcounts share metadata publication.
    /// # C: O(entries + released EA extents)
    pub(crate) fn free_external_xattr_for_deletion(&self, ino: u32) -> Result<(), MountError> {
        self.release_ea_entries(EaSource::Inode(ino), ino)?;
        let (mut bytes, _) = self.read_inode_bytes(ino)?;
        let block = Self::file_acl_of(&bytes);
        if block == 0 { return Ok(()); }
        let sectors = crate::inode::i_blocks(&bytes, &self.sb)?.checked_sub(u64::from(self.xattr_sectors(&bytes)?)).ok_or(MountError::BadBlock)?;
        self.detach_external_block(&mut bytes)?;
        crate::inode::set_i_blocks(&mut bytes, &self.sb, sectors)?;
        self.publish_xattr_storage(ino, &bytes, None, Some(block))
    }
}
