//! Crash-durable orphan-list operations and final orphan eviction.
mod batch;
mod geometry;

use alloc::vec::Vec;
use crate::inode::{Inode, I_OFF_DTIME, EXT4_EXTENTS_FL, I_BLOCK_LEN, S_IFDIR, S_IFMT};
use crate::mount::{Mount, MountError};
use crate::superblock::{SB_OFF_LAST_ORPHAN, SUPERBLOCK_LEN};
use geometry::{orphan_file_blocks, orphan_file_slots};

const ORPHAN_FILE_MAGIC: u32 = 0x0B10_CA04;

impl Mount {
    /// Read the regular inode that owns Linux orphan-file slots. # C: O(1) I/O
    fn orphan_file_inode(&self) -> Result<Inode, MountError> {
        self.read_inode(self.sb.orphan_file_inum)
    }

    /// Validate an orphan-file block and return its usable slot count. # C: O(1)
    fn orphan_file_capacity(&self, inode: &Inode, phys: u64, data: &[u8])
        -> Result<usize, MountError>
    {
        if data.len() != self.sb.block_size as usize { return Err(MountError::BadBlock); }
        let tail = data.len() - 8;
        if u32::from_le_bytes([data[tail], data[tail+1], data[tail+2], data[tail+3]])
            != ORPHAN_FILE_MAGIC { return Err(MountError::BadBlock); }
        if self.sb.has_metadata_csum() {
            let want = crc_orphan(&self.sb, inode.ino, inode.generation, phys, &data[..tail]);
            let got = u32::from_le_bytes([data[tail+4], data[tail+5], data[tail+6], data[tail+7]]);
            if got != want { return Err(MountError::BadChecksum); }
        }
        orphan_file_slots(self.sb.block_size)
    }

    /// Find the persistent orphan-file slot while the caller owns orphan_lock.
    fn orphan_file_location(&self, ino: u32) -> Result<Option<(Inode, u64, usize)>, MountError> {
        let file = self.orphan_file_inode()?;
        let blocks = orphan_file_blocks(file.size, self.sb.block_size)?;
        for logical in 0..blocks {
            let phys = self.resolve_pblock(&file, logical)?;
            let data = self.read_metadata_block_shared(phys)?;
            let cap = self.orphan_file_capacity(&file, phys, &data)?;
            for slot in 0..cap {
                let off = slot * 4;
                if u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) == ino {
                    return Ok(Some((file, phys, off)));
                }
            }
        }
        Ok(None)
    }

    /// Remove one inode from an orphan-file slot. # C: O(file blocks)
    fn orphan_file_del(&self, ino: u32, extra: &[(u64, usize)],
        modify: &mut impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<bool, MountError> {
        let Some((file, phys, off)) = self.orphan_file_location(ino)? else { return Ok(false); };
        let mut ranges = extra.to_vec();
        ranges.push((phys * u64::from(self.sb.block_size), self.sb.block_size as usize));
        self.metadata_modify_ranges(&ranges, |index, data| {
            if index < extra.len() { return modify(index, data); }
            self.orphan_file_capacity(&file, phys, data)?;
            data[off..off + 4].fill(0);
            stamp_orphan(&self.sb, &file, phys, data);
            Ok(())
        })?;
        Ok(true)
    }

    /// Snapshot every non-zero orphan-file slot before recovery mutates it.
    /// # C: O(orphan-file blocks * slots)
    pub(crate) fn orphan_file_entries(&self) -> Result<Vec<u32>, MountError> {
        let file = self.orphan_file_inode()?;
        let blocks = orphan_file_blocks(file.size, self.sb.block_size)?;
        let mut out = Vec::new();
        for logical in 0..blocks {
            let phys = self.resolve_pblock(&file, logical)?;
            let data = self.read_metadata_block_shared(phys)?;
            let cap = self.orphan_file_capacity(&file, phys, &data)?;
            for slot in 0..cap {
                let off = slot * 4;
                let ino = u32::from_le_bytes([data[off], data[off+1], data[off+2], data[off+3]]);
                if ino != 0 { out.push(ino); }
            }
        }
        Ok(out)
    }
}

/// Linux ext4 orphan-file checksum: inode seed + physical block + slots. # C: O(block)
fn crc_orphan(sb: &crate::superblock::Superblock, ino: u32, generation: u32,
              phys: u64, slots: &[u8]) -> u32 {
    let mut c = crc::crc32c_update(crate::csum::inode_seed(sb, ino, generation), &phys.to_le_bytes());
    c = crc::crc32c_update(c, slots);
    c
}

/// Stamp the fixed tail after one orphan slot mutation. # C: O(block)
fn stamp_orphan(sb: &crate::superblock::Superblock, inode: &Inode, phys: u64, data: &mut [u8]) {
    let tail = data.len() - 8;
    data[tail..tail+4].copy_from_slice(&ORPHAN_FILE_MAGIC.to_le_bytes());
    if sb.has_metadata_csum() {
        let c = crc_orphan(sb, inode.ino, inode.generation, phys, &data[..tail]);
        data[tail+4..tail+8].copy_from_slice(&c.to_le_bytes());
    }
}

impl Mount {
    /// Find an inode in the transaction's legacy orphan chain. The head's
    /// predecessor is zero. # C: O(orphan inodes)
    fn orphan_predecessor(&self, head: u32, ino: u32) -> Result<Option<u32>, MountError> {
        let mut previous = 0;
        let mut cur = head;
        let inodes = self.inodes_count();
        let mut remaining = inodes;
        while cur != 0 {
            if remaining == 0 || cur > inodes { return Err(MountError::BadBlock); }
            if cur == ino { return Ok(Some(previous)); }
            previous = cur;
            let (bytes, _) = self.read_inode_bytes(cur)?;
            cur = u32::from_le_bytes(bytes[I_OFF_DTIME..I_OFF_DTIME + 4].try_into().unwrap());
            remaining -= 1;
        }
        Ok(None)
    }

    /// Add an unlinked or truncated inode to the journal's recovery records.
    /// Filesystems without a journal retain the open inode via its VFS owner.
    /// # C: O(orphan inodes + orphan-file slots)
    pub fn orphan_add(&self, ino: u32) -> Result<(), MountError> {
        self.orphan_add_with_metadata(ino, &[], |_, _| Ok(()))
    }

    /// Publish recovery enrollment with the mutation that makes it necessary.
    /// Extra ranges compose after chain fields, including the same inode slot.
    /// # C: O(orphan entries + touched metadata blocks)
    pub(crate) fn orphan_add_with_metadata(&self, ino: u32, extra: &[(u64, usize)],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        self.orphan_add_with_metadata_if(ino, extra, modify, || true)
    }

    /// Caller mutations run first on the current images. Their local decision
    /// determines whether the same publication adds a recovery record.
    /// # C: O(orphan entries + touched metadata blocks)
    pub(crate) fn orphan_add_with_metadata_if(&self, ino: u32, extra: &[(u64, usize)],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>,
        enroll: impl Fn() -> bool) -> Result<(), MountError>
    {
        self.orphan_add_with_metadata_admitted(ino, extra, modify, enroll, || true).map(|_| ())
    }

    /// A contended candidate lifetime vetoes publication; its caller drains
    /// the exact retained candidate only after all chain/buffer locks release.
    /// # C: O(orphan entries + touched metadata blocks)
    pub(crate) fn orphan_add_with_metadata_admitted(&self, ino: u32, extra: &[(u64, usize)],
        mut modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>,
        enroll: impl Fn() -> bool, admit: impl Fn() -> bool) -> Result<bool, MountError>
    {
        self.with_prepared_orphan_add_many(&[ino], extra, &mut modify, |_| enroll(),
            |ranges, apply| self.metadata_modify_ranges_if(ranges, apply, admit))
    }

    /// Remove a journaled orphan during ordinary inode operations. # C: O(orphan inodes + slots)
    pub fn orphan_del(&self, ino: u32) -> Result<(), MountError> {
        if !self.has_data_journal() { return Ok(()); }
        self.orphan_del_recovery(ino)
    }

    /// Remove a persistent recovery record, including a chain inherited on a
    /// filesystem now mounted without a journal. # C: O(orphan inodes + slots)
    pub(crate) fn orphan_del_recovery(&self, ino: u32) -> Result<(), MountError> {
        self.orphan_del_metadata_inner(ino, false, &[], |_, _| Ok(()))
    }

    /// Join orphan removal and caller metadata publication. # C: O(orphan records + metadata ranges)
    pub(crate) fn orphan_del_with_metadata(&self, ino: u32, extra: &[(u64, usize)],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        if !self.has_data_journal() { return self.metadata_modify_ranges(extra, modify); }
        self.orphan_del_metadata_inner(ino, false, extra, modify)
    }

    /// A completed truncate can splice its linked restart record. An unlink
    /// that wins the orphan owner retains the same record through eviction.
    /// # C: O(orphan lookup + changed metadata I/O)
    pub(crate) fn orphan_del_if_linked(&self, ino: u32) -> Result<(), MountError> {
        if !self.has_data_journal() { return Ok(()); }
        self.orphan_del_metadata_inner(ino, true, &[], |_, _| Ok(()))
    }

    fn orphan_del_metadata_inner(&self, ino: u32, only_if_linked: bool, extra: &[(u64, usize)],
        mut modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        self.run_journaled_planned(|m| m.orphan_metadata_credits(&[ino], extra), |m| {
            // SAFETY: filesystem mutations run in sleepable process context.
            let _chain = unsafe { m.orphan_lock.lock() };
            if only_if_linked && m.read_inode(ino)?.links_count == 0 { return Ok(()); }
            if m.sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE != 0
                && m.orphan_file_del(ino, extra, &mut modify)? { return Ok(()); }
            let head = m.read_sb_last_orphan()?;
            let Some(previous) = m.orphan_predecessor(head, ino)? else { return m.metadata_modify_ranges(extra, &mut modify); };
            let (bytes, _) = m.read_inode_bytes(ino)?;
            let next = u32::from_le_bytes(bytes[I_OFF_DTIME..I_OFF_DTIME + 4].try_into().unwrap());
            if next > m.inodes_count() || next == ino { return Err(MountError::BadBlock); }
            if previous == 0 {
                m.publish_orphan_links_with_metadata(&[(ino, 0)], Some(next), extra, &mut modify, || true, || true).map(|_| ())
            } else {
                m.publish_orphan_links_with_metadata(&[(previous, next), (ino, 0)], None, extra, &mut modify, || true, || true).map(|_| ())
            }
        })
    }

    fn publish_orphan_links_with_metadata(&self, links: &[(u32, u32)], head: Option<u32>, extra: &[(u64, usize)],
        mut modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>,
        enroll: impl Fn() -> bool, admit: impl Fn() -> bool) -> Result<bool, MountError>
    {
        let base = links.len() + usize::from(head.is_some());
        let mut ranges = Vec::with_capacity(base + extra.len());
        ranges.extend_from_slice(extra);
        for &(ino, _) in links {
            let off = self.inode_byte_offset(ino)?;
            ranges.push((off, self.sb.inode_size as usize));
        }
        if head.is_some() { ranges.push((self.superblock_offset(), SUPERBLOCK_LEN)); }
        let published = self.metadata_modify_ranges_if(&ranges, |index, bytes| {
            if index < extra.len() { return modify(index, bytes); }
            if !enroll() { return Ok(()); }
            let index = index - extra.len();
            if let Some(&(ino, next)) = links.get(index) {
                #[cfg(not(target_os = "oxide-kernel"))]
                self.check_inode_write_for_tests(ino)?;
                bytes[I_OFF_DTIME..I_OFF_DTIME + 4].copy_from_slice(&next.to_le_bytes());
                crate::csum::stamp_inode_csum(&self.sb, ino, bytes);
            } else {
                bytes[SB_OFF_LAST_ORPHAN..SB_OFF_LAST_ORPHAN + 4]
                    .copy_from_slice(&head.ok_or(MountError::BadBlock)?.to_le_bytes());
                crate::csum::stamp_superblock_csum(&self.sb, bytes);
            }
            Ok(())
        }, admit)?;
        if published { for &(ino, _) in links { self.mark_inode_dirty(ino, false); } }
        Ok(published)
    }

    /// Read the persistent orphan-list head. # C: O(1) metadata read
    pub fn read_sb_last_orphan(&self) -> Result<u32, MountError> {
        let buf = self.read_meta_byte_range(self.superblock_offset(), SUPERBLOCK_LEN)?;
        Ok(u32::from_le_bytes([
            buf[SB_OFF_LAST_ORPHAN], buf[SB_OFF_LAST_ORPHAN + 1],
            buf[SB_OFF_LAST_ORPHAN + 2], buf[SB_OFF_LAST_ORPHAN + 3],
        ]))
    }

    pub(crate) fn clear_legacy_orphan_head(&self) -> Result<(), MountError> {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| {
            let offset = m.superblock_offset();
            let mut sb = m.read_meta_byte_range(offset, SUPERBLOCK_LEN)?;
            if sb[SB_OFF_LAST_ORPHAN..SB_OFF_LAST_ORPHAN + 4] == [0; 4] {
                return Ok(());
            }
            sb[SB_OFF_LAST_ORPHAN..SB_OFF_LAST_ORPHAN + 4].fill(0);
            crate::csum::stamp_superblock_csum(&m.sb, &mut sb);
            m.metadata_write(offset, &sb)
        })
    }

    /// Reclaim every inode left on the orphan list by an interrupted update.
    /// # C: O(N_orphans × N_extents)
    pub(crate) fn orphan_cleanup(&self, entries: Option<&[u32]>) -> Result<(), MountError> {
        let mut remaining = self.inodes_count();
        let mut configured = false;
        loop {
            let head = self.read_sb_last_orphan()?;
            if head == 0 { break; }
            if !configured { self.configure_journal_format()?; configured = true; }
            if remaining == 0 || !self.recover_orphan(head)? {
                self.reject_orphan(true)?;
                break;
            }
            remaining -= 1;
        }
        let loaded;
        let entries = match entries {
            Some(entries) => entries,
            None if self.sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE != 0 => {
                loaded = self.orphan_file_entries()?;
                &loaded
            }
            None => &[],
        };
        if !entries.is_empty() && !configured { self.configure_journal_format()?; }
        for &ino in entries {
            if !self.recover_orphan(ino)? { self.reject_orphan(false)?; }
        }
        Ok(())
    }

    // A corrupt chain is abandoned. Invalid orphan-file slots stay available
    // to offline repair and cannot cause their target inode to be modified.
    fn reject_orphan(&self, legacy_head: bool) -> Result<(), MountError> {
        use crate::superblock::{EXT4_ERROR_FS, SB_OFF_STATE};
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| {
            let offset = m.superblock_offset();
            let mut sb = m.read_meta_byte_range(offset, SUPERBLOCK_LEN)?;
            let state = u16::from_le_bytes(sb[SB_OFF_STATE..SB_OFF_STATE + 2].try_into().unwrap());
            sb[SB_OFF_STATE..SB_OFF_STATE + 2].copy_from_slice(&(state | EXT4_ERROR_FS).to_le_bytes());
            if legacy_head { sb[SB_OFF_LAST_ORPHAN..SB_OFF_LAST_ORPHAN + 4].fill(0); }
            crate::csum::stamp_superblock_csum(&m.sb, &mut sb);
            m.metadata_write(offset, &sb)
        })?;
        crate::rootfs::fserror::report_mount(self, MountError::BadBlock);
        Ok(())
    }

    fn recover_orphan(&self, ino: u32) -> Result<bool, MountError> {
        if ino < self.sb.first_ino || ino > self.inodes_count()
            || self.sb.is_quota_inode(ino) || ino == self.sb.orphan_file_inum { return Ok(false); }
        if !self.inode_allocated(ino)? { return Ok(false); }
        let inode = self.read_inode(ino)?;
        use crate::inode::{flags::EXT4_EA_INODE_FL, S_IFREG, S_IFLNK, S_IFSOCK, S_IFIFO, S_IFCHR, S_IFBLK};
        if inode.dtime > self.inodes_count() || inode.dtime == ino
            || !matches!(inode.file_type(), S_IFREG | S_IFDIR | S_IFLNK | S_IFSOCK | S_IFIFO | S_IFCHR | S_IFBLK) {
            return Ok(false);
        }
        if inode.i_flags & EXT4_EA_INODE_FL != 0 {
            let (raw, _) = self.read_inode_bytes(ino)?;
            if !inode.is_reg() || inode.links_count != 0 || Self::ea_inode_refcount(&raw) != 0 { return Ok(false); }
        }
        #[cfg(feature = "debug-mount")]
        self.debug_orphan_recovery(&inode);
        if inode.links_count == 0 {
            self.free_orphan_inode_inner(ino, true)?;
        } else {
            if !(inode.is_reg() || inode.is_dir() || (inode.is_link() && !inode.fast_symlink)) {
                return Ok(false);
            }
            // Keep the restart record until every block past the durable EOF is freed.
            self.truncate_inode(ino, inode.size)?;
            self.orphan_del_recovery(ino)?;
        }
        Ok(true)
    }

    /// Reclaim an unlinked orphan and retire its persistent record with its inode.
    /// # C: O(N_extents) block frees + metadata transaction
    pub fn free_orphan_inode(&self, ino: u32) -> Result<(), MountError> {
        self.free_orphan_inode_inner(ino, false)
    }

    fn free_orphan_inode_inner(&self, ino: u32, recovering: bool) -> Result<(), MountError> {
        // Linux ext4 evicts the inode's unused preallocation before reclaiming
        // the orphan.  Keep this at the filesystem deletion boundary so mount
        // recovery and direct Mount callers cannot leave an inode PA masked in
        // the allocator after the inode itself has been freed.
        let (bytes, _) = self.read_inode_bytes(ino)?;
        if u16::from_le_bytes([bytes[0x1A], bytes[0x1B]]) != 0 { return Ok(()); }
        self.release_inode_prealloc(ino)?;
        if self.read_inode(ino)?.links_count != 0 { return Ok(()); }
        // Each completed truncate unit remains recoverable from this inode's
        // orphan record until final bitmap/record publication.
        self.truncate_inode_for_deletion(ino)?;
        let directory = (u16::from_le_bytes([bytes[0], bytes[1]]) & S_IFMT) == S_IFDIR;
        self.run_journaled_planned(|m| {
            let mut plan = crate::mount::budgets::CreditPlan::new(m);
            let (raw, _) = m.read_inode_bytes(ino)?;
            m.plan_xattr_retirement(&mut plan, ino, &raw)?;
            // Inode bitmap, descriptor, and predecessor/slot.
            plan.add_unknown_metadata(3)?;
            plan.add_superblock()?;
            plan.finish()
        }, |m| {
            if m.read_inode(ino)?.links_count != 0 { return Ok(()); }
            m.free_external_xattr_for_deletion(ino)?;
            m.finish_orphan_deletion(ino, directory, recovering)
        })
    }
    /// Keep the recovery record until all inode, bitmap and counter changes
    /// are prepared. Final publication frees the slot and splices the record
    /// together; a preparation failure leaves the allocated inode recoverable.
    fn finish_orphan_deletion(&self, ino: u32, directory: bool, recovering: bool) -> Result<(), MountError> {
        // Zero means "allocated/live" to e2fsck, so even an epoch-zero hosted
        // clock must publish a nonzero deletion timestamp when the inode bit
        // is cleared. Linux normally gets that invariant from wall time.
        let deleted_dtime = (self.current_time().sec as u32).max(1);
        let quota_owner = self.read_inode(ino)?;
        // SAFETY: final inode deletion owns no spinlock and may wait for the chain.
        let _chain = unsafe { self.orphan_lock.lock() };
        let record = self.has_data_journal() || recovering;
        let file = if record && self.sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE != 0 {
            self.orphan_file_location(ino)?
        } else { None };
        let mut link = None;
        let mut head = None;
        if record && file.is_none() {
            let current = self.read_sb_last_orphan()?;
            if let Some(previous) = self.orphan_predecessor(current, ino)? {
                let (bytes, _) = self.read_inode_bytes(ino)?;
                let next = u32::from_le_bytes(bytes[I_OFF_DTIME..I_OFF_DTIME + 4].try_into().unwrap());
                if next > self.inodes_count() || next == ino { return Err(MountError::BadBlock); }
                if previous == 0 { head = Some(next); } else { link = Some((previous, next)); }
            }
        }
        let mut ranges = Vec::with_capacity(3);
        let off = self.inode_byte_offset(ino)?;
        ranges.push((off, self.sb.inode_size as usize));
        if let Some((previous, _)) = link {
            let off = self.inode_byte_offset(previous)?;
            ranges.push((off, self.sb.inode_size as usize));
        }
        if head.is_some() { ranges.push((self.superblock_offset(), SUPERBLOCK_LEN)); }
        if let Some((_, phys, _)) = &file {
            ranges.push((*phys * u64::from(self.sb.block_size), self.sb.block_size as usize));
        }
        self.free_inode_typed_with_metadata(ino, directory, &ranges, |index, bytes| {
            if index == 0 {
                #[cfg(not(target_os = "oxide-kernel"))]
                self.check_inode_write_for_tests(ino)?;
                bytes[0x04..0x08].fill(0);
                bytes[0x6C..0x70].fill(0);
                crate::inode::set_i_blocks(bytes, &self.sb, 0)?;
                bytes[I_OFF_DTIME..I_OFF_DTIME + 4].copy_from_slice(&deleted_dtime.to_le_bytes());
                let flags = u32::from_le_bytes(bytes[0x20..0x24].try_into().unwrap());
                if flags & EXT4_EXTENTS_FL == 0 { bytes[0x28..0x28 + I_BLOCK_LEN].fill(0); }
                crate::csum::stamp_inode_csum(&self.sb, ino, bytes);
            } else if let Some((previous, next)) = link {
                #[cfg(not(target_os = "oxide-kernel"))]
                self.check_inode_write_for_tests(previous)?;
                bytes[I_OFF_DTIME..I_OFF_DTIME + 4].copy_from_slice(&next.to_le_bytes());
                crate::csum::stamp_inode_csum(&self.sb, previous, bytes);
            } else if let Some(next) = head {
                bytes[SB_OFF_LAST_ORPHAN..SB_OFF_LAST_ORPHAN + 4].copy_from_slice(&next.to_le_bytes());
                crate::csum::stamp_superblock_csum(&self.sb, bytes);
            } else if let Some((owner, phys, off)) = &file {
                self.orphan_file_capacity(owner, *phys, bytes)?;
                bytes[*off..*off + 4].fill(0);
                stamp_orphan(&self.sb, owner, *phys, bytes);
            }
            Ok(())
        })?;
        self.release_inode_quota(ino, &quota_owner)?;
        self.mark_inode_dirty(ino, false);
        if let Some((previous, _)) = link { self.mark_inode_dirty(previous, false); }
        Ok(())
    }

}

#[cfg(test)]
#[path = "orphan/tests/counts.rs"]
mod count_tests;
