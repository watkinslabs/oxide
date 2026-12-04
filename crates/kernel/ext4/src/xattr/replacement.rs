//! Joined parent replacement, physical entry retirement and orphan enrollment.
use alloc::{collections::BTreeMap, vec::Vec};
use core::cell::{Cell, RefCell};
use crate::{Mount, MountError};
use super::lifecycle::NewXattrBlock;
use crate::superblock::{COMPAT_EXT_ATTR, SB_OFF_FEATURE_COMPAT, SUPERBLOCK_LEN};

#[derive(Clone, Copy)]
pub(crate) struct XattrUpdate {
    pub(crate) mode: Option<u16>,
    /// Replacement on-disk `i_flags`.  fscrypt uses this to publish its
    /// private context and `EXT4_ENCRYPT_FL` under the same journal handle.
    pub(crate) flags: Option<u32>,
    pub(crate) ctime: vfs::Timespec64,
}

impl Mount {
    pub(super) fn replace_xattr_storage(&self, ino: u32, target: &[u8],
        external: Option<NewXattrBlock<'_>>, old_block: Option<u64>, rewrite_old: bool,
        ibody_refs: &[u32], block_refs: &[u32], new_refs: u64,
        update: Option<XattrUpdate>) -> Result<Vec<u32>, MountError>
    {
        let mut counts = BTreeMap::<u32, (u64, u64)>::new();
        for &ea in ibody_refs { counts.entry(ea).or_default().0 += 1; }
        for &ea in block_refs { counts.entry(ea).or_default().1 += 1; }
        let old_refs = (ibody_refs.len() + block_refs.len()) as u64;
        let candidates: Vec<_> = counts.keys().copied().collect();
        let inode_off = self.inode_byte_offset(ino)?;
        loop {
            let last = RefCell::new(Vec::new());
            let waiting = RefCell::new(Vec::new());
            let free = Cell::new(false);
            let retire_values = Cell::new(rewrite_old);
            let (raw, _) = self.read_inode_bytes(ino)?;
            let old = crate::inode::i_blocks(&raw, &self.sb)?;
            let new = crate::inode::i_blocks(target, &self.sb)?;
            let mut ranges = Vec::new();
            if let Some(block) = old_block { ranges.push((block * u64::from(self.sb.block_size), self.sb.block_size as usize)); }
            let external_index = ranges.len();
            if let Some(storage) = external.as_ref() { ranges.push((storage.block() * u64::from(self.sb.block_size), self.sb.block_size as usize)); }
            let ea_index = ranges.len();
            for &ea in &candidates { ranges.push((self.inode_byte_offset(ea)?, self.sb.inode_size as usize)); }
            let parent_index = ranges.len();
            ranges.push((inode_off, self.sb.inode_size as usize));
            let advertise = self.live_feature_compat() & COMPAT_EXT_ATTR == 0;
            let feature_index = ranges.len();
            if advertise { ranges.push((self.superblock_offset(), SUPERBLOCK_LEN)); }
            self.account_i_blocks_delta64(ino, old, new)?;
            if let Err(error) = self.account_ea_inode_refs(ino, old_refs, new_refs) {
                return Err(self.rollback_i_blocks_delta64(ino, new, old, error));
            }
            let result = self.with_prepared_orphan_add_many(&candidates, &ranges, |index, bytes| {
                if !waiting.borrow().is_empty() { return Ok(()); }
                if index == 0 && old_block.is_some() {
                    let block = old_block.unwrap();
                    let refs = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
                    if refs == 0 { return Err(MountError::BadBlock); }
                    if refs == 1 {
                        if let Some(entry) = self.xattr_cache_remove(block, bytes).filter(|entry| !entry.unused()) {
                            waiting.borrow_mut().push(entry);
                            return Ok(());
                        }
                        free.set(true);
                        retire_values.set(true);
                    }
                    bytes[4..8].copy_from_slice(&(refs - 1).to_le_bytes());
                    crate::csum::stamp_xattr_block_csum(&self.sb, block, bytes);
                } else if index == external_index && external.is_some() {
                    external.as_ref().unwrap().prepare(self, bytes)?;
                } else if index >= ea_index && index < parent_index {
                    let ea = candidates[index - ea_index];
                    let (ibody, block) = counts[&ea];
                    let decrement = ibody + if retire_values.get() { block } else { 0 };
                    if decrement == 0 { return Ok(()); }
                    let refs = Self::ea_inode_refcount(bytes);
                    let next = refs.checked_sub(decrement).ok_or(MountError::BadBlock)?;
                    if next == 0 {
                        if let Some(entry) = self.ea_inode_cache_remove(self.ea_inode_hash(bytes), ea).filter(|entry| !entry.unused()) {
                            waiting.borrow_mut().push(entry);
                            return Ok(());
                        }
                        last.borrow_mut().push(ea);
                        bytes[0x1a..0x1c].fill(0);
                    }
                    #[cfg(not(target_os = "oxide-kernel"))]
                    self.check_inode_write_for_tests(ea)?;
                    Self::set_ea_inode_refcount(bytes, next);
                    crate::csum::stamp_inode_csum(&self.sb, ea, bytes);
                } else if index == parent_index {
                    self.project_xattr_inode(ino, bytes, target, old, new)?;
                    if let Some(update) = update {
                        if let Some(mode) = update.mode {
                            let kind = u16::from_le_bytes(bytes[..2].try_into().unwrap()) & crate::inode::S_IFMT;
                            bytes[..2].copy_from_slice(&(kind | (mode & 0o7777)).to_le_bytes());
                        }
                        if let Some(flags) = update.flags {
                            bytes[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
                        }
                        crate::timestamp::set_xtime(bytes, self.sb.inode_size as usize, 0x0c, 0x84, update.ctime);
                        crate::csum::stamp_inode_csum(&self.sb, ino, bytes);
                    }
                } else if advertise && index == feature_index {
                    let off = SB_OFF_FEATURE_COMPAT;
                    let flags = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
                    bytes[off..off + 4].copy_from_slice(&(flags | COMPAT_EXT_ATTR).to_le_bytes());
                    crate::csum::stamp_superblock_csum(&self.sb, bytes);
                }
                Ok(())
            }, |ea| last.borrow().contains(&ea), |ranges, apply| {
                if let Some(block) = old_block {
                    self.free_block_with_metadata_if(block, ranges, apply,
                        || if waiting.borrow().is_empty() { Some(free.get()) } else { None })
                } else {
                    self.metadata_modify_ranges_if(ranges, apply, || waiting.borrow().is_empty())
                }
            });
            match result {
                Ok(true) => {
                    if advertise { self.publish_xattr_feature(); }
                    self.mark_inode_dirty(ino, false);
                    return Ok(last.into_inner());
                }
                Ok(false) => {
                    self.account_ea_inode_refs(ino, new_refs, old_refs)?;
                    self.account_i_blocks_delta64(ino, new, old)?;
                    let entries = waiting.into_inner();
                    if entries.is_empty() { return Err(MountError::BadBlock); }
                    for entry in entries { entry.wait_unused(); }
                }
                Err(error) => {
                    let error = match self.account_ea_inode_refs(ino, new_refs, old_refs) {
                        Ok(()) => error,
                        Err(rollback) => rollback,
                    };
                    return Err(self.rollback_i_blocks_delta64(ino, new, old, error));
                }
            }
        }
    }
}
