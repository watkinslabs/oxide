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
    fn block(&self) -> u64 {
        match self { Self::Write(block, _) => *block, Self::Share(lease) => lease.id() }
    }

    fn prepare(&self, mount: &Mount, bytes: &mut [u8]) -> Result<(), MountError> {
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
            sectors = self.sb.sectors_per_block();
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
            let old = Self::i_blocks_of(&raw);
            let value_sectors = size.div_ceil(self.sb.block_size).checked_mul(self.sb.sectors_per_block()).ok_or(MountError::BadBlock)?;
            let sectors = old.checked_sub(value_sectors).ok_or(MountError::BadBlock)?;
            self.account_i_blocks_delta(parent, old, sectors)?;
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
                            bytes[0x1c..0x20].copy_from_slice(&sectors.to_le_bytes());
                            crate::csum::stamp_inode_csum(&self.sb, ino, bytes);
                        }
                        EaSource::Block(block) => crate::csum::stamp_xattr_block_csum(&self.sb, block, bytes),
                    }
                } else {
                    #[cfg(not(target_os = "oxide-kernel"))]
                    self.check_inode_write_for_tests(parent)?;
                    bytes[0x1c..0x20].copy_from_slice(&sectors.to_le_bytes());
                    crate::csum::stamp_inode_csum(&self.sb, parent, bytes);
                }
                Ok(())
            });
            let last = match result {
                Ok(last) => last,
                Err(error) => return Err(self.rollback_i_blocks_delta(parent, sectors, old, error)),
            };
            self.mark_inode_dirty(parent, false);
            if last { self.free_orphan_inode(ea)?; }
        }
    }

    pub(super) fn release_ibody_ea_entries(&self, ino: u32) -> Result<(), MountError> {
        self.release_ea_entries(EaSource::Inode(ino), ino)
    }

    pub(super) fn release_private_block_ea_entries(&self, ino: u32, block: u64) -> Result<(), MountError> {
        self.release_ea_entries(EaSource::Block(block), ino)
    }

    /// Publish the prepared inode and optional new external storage with the
    /// old reference's retirement, using one canonical metadata owner.
    pub(super) fn publish_xattr_storage(&self, ino: u32, replacement: &[u8],
        external: Option<NewXattrBlock<'_>>, old_block: Option<u64>) -> Result<(), MountError>
    {
        if let Some(old) = old_block { return self.release_xattr_block_with_inode(ino, old, replacement, external); }
        let (current, offset) = self.read_inode_bytes(ino)?;
        let old = Self::i_blocks_of(&current);
        let new = Self::i_blocks_of(replacement);
        self.account_i_blocks_delta(ino, old, new)?;
        let mut target = replacement.to_vec();
        crate::csum::stamp_inode_csum(&self.sb, ino, &mut target);
        let mut ranges = Vec::with_capacity(2);
        if let Some(storage) = external.as_ref() { ranges.push((storage.block() * u64::from(self.sb.block_size), self.sb.block_size as usize)); }
        ranges.push((offset, self.sb.inode_size as usize));
        let result = self.metadata_modify_ranges(&ranges, |index, bytes| {
            if let Some(storage) = external.as_ref().filter(|_| index == 0) { storage.prepare(self, bytes)?; }
            else {
                #[cfg(not(target_os = "oxide-kernel"))]
                self.check_inode_write_for_tests(ino)?;
                bytes.copy_from_slice(&target);
            }
            Ok(())
        });
        if let Err(error) = result { return Err(self.rollback_i_blocks_delta(ino, new, old, error)); }
        self.mark_inode_dirty(ino, false);
        Ok(())
    }

    /// Retire the old block and publish the replacement inode together. Shared
    /// block references and physical free decisions use current guarded bytes.
    fn release_xattr_block_with_inode(&self, ino: u32, block: u64, replacement: &[u8], external: Option<NewXattrBlock<'_>>) -> Result<(), MountError> {
        let inode_off = self.inode_byte_offset(ino)?;
        let mut target = replacement.to_vec();
        crate::csum::stamp_inode_csum(&self.sb, ino, &mut target);
        loop {
            let decision = core::cell::Cell::new(Some(false));
            let waiting = core::cell::RefCell::new(None);
            let need_values = core::cell::Cell::new(false);
            let (current, _) = self.read_inode_bytes(ino)?;
            let old = Self::i_blocks_of(&current);
            let new = Self::i_blocks_of(&target);
            self.account_i_blocks_delta(ino, old, new)?;
            let mut ranges = alloc::vec![(block * u64::from(self.sb.block_size), self.sb.block_size as usize)];
            if let Some(storage) = external.as_ref() { ranges.push((storage.block() * u64::from(self.sb.block_size), self.sb.block_size as usize)); }
            ranges.push((inode_off, self.sb.inode_size as usize));
            let published = self.free_block_with_metadata_if(block, &ranges, |index, bytes| {
                if index != 0 {
                    if decision.get().is_none() { return Ok(()); }
                    if let Some(storage) = external.as_ref().filter(|_| index == 1) { storage.prepare(self, bytes)?; }
                    else {
                        #[cfg(not(target_os = "oxide-kernel"))]
                        self.check_inode_write_for_tests(ino)?;
                        bytes.copy_from_slice(&target);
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
                Err(error) => return Err(self.rollback_i_blocks_delta(ino, new, old, error)),
                Ok(true) => { self.mark_inode_dirty(ino, false); return Ok(()); }
                Ok(false) => {
                    self.account_i_blocks_delta(ino, new, old)?;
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
        let sectors = Self::i_blocks_of(&bytes).checked_sub(self.xattr_sectors(&bytes)?).ok_or(MountError::BadBlock)?;
        Self::detach_external_block(&mut bytes, self.sb.block_size as usize);
        bytes[0x1c..0x20].copy_from_slice(&sectors.to_le_bytes());
        self.publish_xattr_storage(ino, &bytes, None, Some(block))
    }
}
