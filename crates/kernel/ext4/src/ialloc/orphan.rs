//! Crash-durable orphan-list operations and final orphan eviction.

use alloc::vec::Vec;
use crate::gdt;
use crate::inode::{Inode, I_OFF_DTIME, EXT4_EXTENTS_FL, I_BLOCK_LEN, S_IFDIR, S_IFMT};
use crate::mount::{Mount, MountError};
use crate::superblock::{SB_OFF_LAST_ORPHAN, SUPERBLOCK_LEN, SUPERBLOCK_OFFSET};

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
        if data.len() < 8 { return Err(MountError::BadBlock); }
        let tail = data.len() - 8;
        if u32::from_le_bytes([data[tail], data[tail+1], data[tail+2], data[tail+3]])
            != ORPHAN_FILE_MAGIC { return Err(MountError::BadBlock); }
        if self.sb.has_metadata_csum() {
            let want = crc_orphan(&self.sb, inode.ino, inode.generation, phys, &data[..tail]);
            let got = u32::from_le_bytes([data[tail+4], data[tail+5], data[tail+6], data[tail+7]]);
            if got != want { return Err(MountError::BadChecksum); }
        }
        Ok(tail / 4)
    }

    /// Add one inode to an empty orphan-file slot. # C: O(file blocks)
    fn orphan_file_add(&self, ino: u32) -> Result<bool, MountError> {
        let file = self.orphan_file_inode()?;
        let blocks = file.size.div_ceil(self.sb.block_size as u64) as u32;
        let mut vacant = None;
        for logical in 0..blocks {
            let phys = self.resolve_pblock(&file, logical)?;
            let data = self.read_file_block_meta(&file, logical)?;
            let cap = self.orphan_file_capacity(&file, phys, &data)?;
            for slot in 0..cap {
                let off = slot * 4;
                let existing = u32::from_le_bytes(data[off..off+4].try_into().unwrap());
                if existing == ino { return Ok(true); }
                if existing == 0 && vacant.is_none() { vacant = Some((logical, phys, off)); }
            }
        }
        if let Some((logical, phys, off)) = vacant {
            let mut data = self.read_file_block_meta(&file, logical)?;
            data[off..off+4].copy_from_slice(&ino.to_le_bytes());
            stamp_orphan(&self.sb, &file, phys, &mut data);
            self.write_file_block_meta(&file, logical, &data)?;
            self.set_orphan_present(true)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Remove one inode from an orphan-file slot. # C: O(file blocks)
    fn orphan_file_del(&self, ino: u32) -> Result<bool, MountError> {
        let file = self.orphan_file_inode()?;
        let blocks = file.size.div_ceil(self.sb.block_size as u64) as u32;
        for logical in 0..blocks {
            let phys = self.resolve_pblock(&file, logical)?;
            let mut data = self.read_file_block_meta(&file, logical)?;
            let cap = self.orphan_file_capacity(&file, phys, &data)?;
            for slot in 0..cap {
                let off = slot * 4;
                if u32::from_le_bytes([data[off], data[off+1], data[off+2], data[off+3]]) == ino {
                    data[off..off+4].fill(0);
                    stamp_orphan(&self.sb, &file, phys, &mut data);
                    self.write_file_block_meta(&file, logical, &data)?;
                    if self.orphan_file_entries()?.is_empty() { self.set_orphan_present(false)?; }
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Set the superblock's `ORPHAN_PRESENT` bit through its journal owner.
    /// # C: O(1024-byte read/write)
    fn set_orphan_present(&self, present: bool) -> Result<(), MountError> {
        let mut bytes = self.read_meta_byte_range(SUPERBLOCK_OFFSET, SUPERBLOCK_LEN)?;
        let off = 0x64;
        let mut bits = u32::from_le_bytes([bytes[off], bytes[off+1], bytes[off+2], bytes[off+3]]);
        if present { bits |= crate::superblock::RO_COMPAT_ORPHAN_PRESENT; }
        else { bits &= !crate::superblock::RO_COMPAT_ORPHAN_PRESENT; }
        bytes[off..off+4].copy_from_slice(&bits.to_le_bytes());
        crate::csum::stamp_superblock_csum(&self.sb, &mut bytes);
        self.metadata_write(SUPERBLOCK_OFFSET, &bytes)
    }

    /// Snapshot every non-zero orphan-file slot before recovery mutates it.
    /// # C: O(orphan-file blocks * slots)
    pub(crate) fn orphan_file_entries(&self) -> Result<Vec<u32>, MountError> {
        let file = self.orphan_file_inode()?;
        let blocks = file.size.div_ceil(self.sb.block_size as u64) as u32;
        let mut out = Vec::new();
        for logical in 0..blocks {
            let phys = self.resolve_pblock(&file, logical)?;
            let data = self.read_file_block_meta(&file, logical)?;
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
        let mut remaining = self.sb.inodes_count;
        while cur != 0 {
            if remaining == 0 || cur > self.sb.inodes_count { return Err(MountError::BadBlock); }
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
        if !self.has_data_journal() { return Ok(()); }
        self.run_journaled(|m| {
            // SAFETY: filesystem mutations run in sleepable process context.
            let _chain = unsafe { m.orphan_lock.lock() };
            let head = m.read_sb_last_orphan()?;
            if m.orphan_predecessor(head, ino)?.is_some() { return Ok(()); }
            if m.sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE != 0
                && m.orphan_file_add(ino)? { return Ok(()); }
            let (mut bytes, _) = m.read_inode_bytes(ino)?;
            bytes[I_OFF_DTIME..I_OFF_DTIME + 4].copy_from_slice(&head.to_le_bytes());
            m.write_inode_bytes(ino, &bytes)?;
            m.set_sb_last_orphan(ino)
        })
    }

    /// Remove a journaled orphan during ordinary inode operations. # C: O(orphan inodes + slots)
    pub fn orphan_del(&self, ino: u32) -> Result<(), MountError> {
        if !self.has_data_journal() { return Ok(()); }
        self.orphan_del_recovery(ino)
    }

    /// Remove a persistent recovery record, including a chain inherited on a
    /// filesystem now mounted without a journal. # C: O(orphan inodes + slots)
    pub(crate) fn orphan_del_recovery(&self, ino: u32) -> Result<(), MountError> {
        self.run_journaled(|m| {
            // SAFETY: filesystem mutations run in sleepable process context.
            let _chain = unsafe { m.orphan_lock.lock() };
            if m.sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE != 0
                && m.orphan_file_del(ino)? { return Ok(()); }
            let head = m.read_sb_last_orphan()?;
            let Some(previous) = m.orphan_predecessor(head, ino)? else { return Ok(()); };
            let (mut bytes, _) = m.read_inode_bytes(ino)?;
            let next = u32::from_le_bytes(bytes[I_OFF_DTIME..I_OFF_DTIME + 4].try_into().unwrap());
            if next > m.sb.inodes_count || next == ino { return Err(MountError::BadBlock); }
            if previous == 0 {
                m.set_sb_last_orphan(next)?;
            } else {
                let (mut prior, _) = m.read_inode_bytes(previous)?;
                prior[I_OFF_DTIME..I_OFF_DTIME + 4].copy_from_slice(&next.to_le_bytes());
                m.write_inode_bytes(previous, &prior)?;
            }
            bytes[I_OFF_DTIME..I_OFF_DTIME + 4].fill(0);
            m.write_inode_bytes(ino, &bytes)
        })
    }

    /// Read the persistent orphan-list head. # C: O(1) metadata read
    pub fn read_sb_last_orphan(&self) -> Result<u32, MountError> {
        let buf = self.read_meta_byte_range(SUPERBLOCK_OFFSET, SUPERBLOCK_LEN)?;
        Ok(u32::from_le_bytes([
            buf[SB_OFF_LAST_ORPHAN], buf[SB_OFF_LAST_ORPHAN + 1],
            buf[SB_OFF_LAST_ORPHAN + 2], buf[SB_OFF_LAST_ORPHAN + 3],
        ]))
    }

    /// Store the persistent orphan-list head. # C: O(1) metadata write
    pub(crate) fn set_sb_last_orphan(&self, val: u32) -> Result<(), MountError> {
        let mut bytes = self.read_meta_byte_range(SUPERBLOCK_OFFSET, SUPERBLOCK_LEN)?;
        bytes[SB_OFF_LAST_ORPHAN..SB_OFF_LAST_ORPHAN + 4].copy_from_slice(&val.to_le_bytes());
        crate::csum::stamp_superblock_csum(&self.sb, &mut bytes);
        self.metadata_write(SUPERBLOCK_OFFSET, &bytes)
    }

    /// Reclaim every inode left on the orphan list by an interrupted update.
    /// # C: O(N_orphans × N_extents)
    pub fn orphan_cleanup(&self) -> Result<(), MountError> {
        let mut remaining = self.sb.inodes_count;
        loop {
            let head = self.read_sb_last_orphan()?;
            if head == 0 { break; }
            if remaining == 0 || !self.recover_orphan(head)? {
                self.reject_orphan(true)?;
                break;
            }
            remaining -= 1;
        }
        if self.sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE != 0 {
            for ino in self.orphan_file_entries()? {
                if !self.recover_orphan(ino)? { self.reject_orphan(false)?; }
            }
        }
        Ok(())
    }

    // A corrupt chain is abandoned. Invalid orphan-file slots stay available
    // to offline repair and cannot cause their target inode to be modified.
    fn reject_orphan(&self, legacy_head: bool) -> Result<(), MountError> {
        use crate::superblock::{EXT4_ERROR_FS, SB_OFF_STATE};
        self.run_journaled(|m| {
            let mut sb = m.read_meta_byte_range(SUPERBLOCK_OFFSET, SUPERBLOCK_LEN)?;
            let state = u16::from_le_bytes(sb[SB_OFF_STATE..SB_OFF_STATE + 2].try_into().unwrap());
            sb[SB_OFF_STATE..SB_OFF_STATE + 2].copy_from_slice(&(state | EXT4_ERROR_FS).to_le_bytes());
            if legacy_head { sb[SB_OFF_LAST_ORPHAN..SB_OFF_LAST_ORPHAN + 4].fill(0); }
            crate::csum::stamp_superblock_csum(&m.sb, &mut sb);
            m.metadata_write(SUPERBLOCK_OFFSET, &sb)
        })?;
        crate::rootfs::fserror::report_mount(self, MountError::BadBlock);
        Ok(())
    }

    fn recover_orphan(&self, ino: u32) -> Result<bool, MountError> {
        if ino < self.sb.first_ino || ino > self.sb.inodes_count
            || self.sb.is_quota_inode(ino) || ino == self.sb.orphan_file_inum { return Ok(false); }
        let (group, index) = gdt::locate_inode(&self.sb, ino)?;
        let descriptors = self.read_gdt_bytes()?;
        if gdt::inode_uninit(&descriptors, group, &self.sb) { return Ok(false); }
        let desc = gdt::parse_descriptor(&descriptors, group, &self.sb)?;
        let bitmap = self.read_inode_bitmap(&descriptors, group, desc.inode_bitmap * u64::from(self.sb.block_size))?;
        let bits = bitmap.get(index as usize / 8).ok_or(MountError::BadBlock)?;
        if bits & (1 << (index % 8)) == 0 { return Ok(false); }
        let inode = self.read_inode(ino)?;
        use crate::inode::{flags::EXT4_EA_INODE_FL, S_IFREG, S_IFLNK, S_IFSOCK, S_IFIFO, S_IFCHR, S_IFBLK};
        if inode.dtime > self.sb.inodes_count || inode.dtime == ino || inode.i_flags & EXT4_EA_INODE_FL != 0
            || !matches!(inode.file_type(), S_IFREG | S_IFDIR | S_IFLNK | S_IFSOCK | S_IFIFO | S_IFCHR | S_IFBLK) {
            return Ok(false);
        }
        if inode.links_count == 0 {
            self.free_orphan_inode_inner(ino, true)?;
        } else {
            if !(inode.is_reg() || inode.is_dir() || (inode.is_link() && !inode.fast_symlink)) {
                return Ok(false);
            }
            // Keep the restart record until every block past the durable EOF is freed.
            self.run_journaled(|m| {
                m.truncate_inode(ino, inode.size)?;
                m.orphan_del_recovery(ino)
            })?;
        }
        Ok(true)
    }

    /// Free an unlinked orphan after it leaves the persistent list.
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
        self.run_journaled(|m| {
            let (bytes, _off) = m.read_inode_bytes(ino)?;
            if u16::from_le_bytes([bytes[0x1A], bytes[0x1B]]) != 0 { return Ok(()); }
            if (u16::from_le_bytes([bytes[0x00], bytes[0x01]]) & S_IFMT) == S_IFDIR {
                let group = (ino - 1) / m.sb.inodes_per_group;
                {
                    // SAFETY: process context, with no spinlock held.
                    let _gdt_guard = unsafe { m.gdt_lock.lock() };
                    let mut gdt_bytes = m.read_gdt_bytes()?;
                    gdt::adjust_used_dirs(&mut gdt_bytes, group, &m.sb, -1)?;
                    m.persist_gdt_slot_bytes_meta(group, &gdt_bytes)?;
                }
            }
            m.truncate_inode_for_deletion(ino)?;
            m.free_external_xattr_for_deletion(ino)?;
            // The orphan record comes off only once the blocks and the xattr
            // block are gone. It is the ONLY thing that lets a later mount
            // finish an eviction this one does not: an inode spliced out of
            // the list first, then interrupted, is left with no links, no
            // dtime, its data blocks still marked in use and nothing on disk
            // that names it, which no recovery pass can reach.
            if recovering { m.orphan_del_recovery(ino)?; } else { m.orphan_del(ino)?; }
            let (mut bytes, _off) = m.read_inode_bytes(ino)?;
            bytes[0x04..0x08].copy_from_slice(&0u32.to_le_bytes());
            bytes[0x6C..0x70].copy_from_slice(&0u32.to_le_bytes());
            bytes[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
            bytes[I_OFF_DTIME..I_OFF_DTIME + 4].copy_from_slice(&super::DELETED_DTIME.to_le_bytes());
            // Truncation left a valid empty tree for an extent-format inode.
            let flags = u32::from_le_bytes(bytes[0x20..0x24].try_into().unwrap());
            if flags & EXT4_EXTENTS_FL == 0 { bytes[0x28..0x28 + I_BLOCK_LEN].fill(0); }
            m.write_inode_bytes(ino, &bytes)?;
            m.free_inode(ino)
        })
    }
}
