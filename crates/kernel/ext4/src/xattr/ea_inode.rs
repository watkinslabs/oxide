//! Linux EA-inode value reader and persistent value metadata helpers.

use alloc::vec::Vec;

use crate::inode::flags::EXT4_EA_INODE_FL;
use crate::inode::{S_IFREG, S_IFMT};
use crate::mount::{Mount, MountError};

const I_VERSION_LO: usize = 0x24;
const I_CTIME: usize = 0x0C;
const I_ATIME: usize = 0x08;
const EA_REF_MAX: u64 = u64::MAX;
const EA_VALUE_MAX: usize = 64 * 1024;

impl Mount {
    /// Linux's fscrypt-independent EA-inode content hash. # C: O(value length)
    pub(crate) fn ea_value_hash(&self, value: &[u8]) -> u32 {
        crc::crc32c_update(self.sb.metadata_csum_seed(), value)
    }

    /// Allocate an unlinked regular inode and write one large xattr value into
    /// its extent data. The parent inode supplies Linux's allocation goal and
    /// owner ids; the EA inode itself remains hidden from directory lookup.
    /// # C: O(value length / block_size) + extent insertion
    pub(crate) fn create_ea_inode_in_transaction(&self, parent_ino: u32, value: &[u8])
        -> Result<u32, MountError>
    {
        if value.is_empty() || value.len() > EA_VALUE_MAX {
            return Err(MountError::NoSpace);
        }
        let parent = self.read_inode(parent_ino)?;
        let group = (parent_ino - 1) / self.sb.inodes_per_group;
        self.with_new_inode_cleanup(group, false, |new| {
        let ino = new.ino;
        let (_, mut raw) = self.init_inode_with_parent_bytes(
            &parent, ino, S_IFREG | 0o600, 1, parent.uid, parent.gid)?;
        new.initialized();
        let mut flags = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap());
        flags |= EXT4_EA_INODE_FL;
        raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
        raw[I_ATIME..I_ATIME + 4].copy_from_slice(&self.ea_value_hash(value).to_le_bytes());
        Self::set_ea_inode_refcount(&mut raw, 1);
        self.write_inode_bytes(ino, &raw)?;

        let bs = self.sb.block_size as usize;
        let mut off = 0;
        while off < value.len() {
            let end = core::cmp::min(off + bs, value.len());
            let mut block = alloc::vec![0u8; bs];
            block[..end - off].copy_from_slice(&value[off..end]);
            self.append_block(ino, &block)?;
            off = end;
        }
        self.set_inode_size(ino, value.len() as u64)?;
        new.published();
        Ok(ino)
        }, || Ok(()), || Ok(()))
    }

    /// Find a byte-identical cached EA inode or create one and publish its
    /// reusable cache identity. Hash candidates are always re-read and
    /// compared, matching Linux mbcache collision handling. # C: O(N * value length)
    pub(crate) fn lookup_create_ea_inode(&self, parent_ino: u32, value: &[u8])
        -> Result<(u32, bool), MountError>
    {
        let hash = self.ea_value_hash(value);
        let candidates: Vec<super::cache::CacheLease> = if self.behaviour().mbcache {
            self.state.lock().ea_inode_cache.get(&hash)
                .map(|entries| entries.iter().map(|entry| entry.lease()).collect()).unwrap_or_default()
        } else {
            Vec::new()
        };
        for lease in candidates {
            let ino = lease.id() as u32;
            let Ok(node) = self.read_inode(ino) else { continue };
            if node.size != value.len() as u64 || node.i_flags & EXT4_EA_INODE_FL == 0 { continue; }
            let Ok(existing) = self.read_ea_inode_value(ino, value.len()) else { continue };
            if existing == value {
                self.inc_ea_inode_ref(ino)?;
                return Ok((ino, false));
            }
        }
        let ino = self.create_ea_inode_in_transaction(parent_ino, value)?;
        if self.behaviour().mbcache { self.ea_inode_cache_insert(hash, ino); }
        Ok((ino, true))
    }

    fn inc_ea_inode_ref(&self, ino: u32) -> Result<(), MountError> {
        let off = self.inode_byte_offset(ino)?;
        let _guards = self.metadata_write_guards_for_lbas(&[off / u64::from(self.sb.block_size)]);
        let (mut raw, _) = self.read_inode_bytes(ino)?;
        let refs = Self::ea_inode_refcount(&raw);
        if refs == 0 || refs == EA_REF_MAX { return Err(MountError::BadBlock); }
        Self::set_ea_inode_refcount(&mut raw, refs + 1);
        self.write_inode_bytes(ino, &raw)
    }

    fn ea_inode_cache_insert(&self, hash: u32, ino: u32) {
        let Ok(off) = self.inode_byte_offset(ino) else { return; };
        let _guards = self.metadata_write_guards_for_lbas(&[off / u64::from(self.sb.block_size)]);
        let Ok((raw, _)) = self.read_inode_bytes(ino) else { return; };
        if Self::ea_inode_refcount(&raw) == 0 || self.ea_inode_hash(&raw) != hash
            || u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap()) & EXT4_EA_INODE_FL == 0 { return; }
        let mut state = self.state.lock();
        let list = state.ea_inode_cache.entry(hash).or_default();
        if !list.iter().any(|entry| entry.id() == u64::from(ino)) {
            list.push(super::cache::CacheEntry::new(u64::from(ino)));
        }
    }

    pub(super) fn ea_inode_cache_remove(&self, hash: u32, ino: u32) -> Option<alloc::sync::Arc<super::cache::CacheEntry>> {
        let mut state = self.state.lock();
        let list = state.ea_inode_cache.get_mut(&hash)?;
        let index = list.iter().position(|entry| entry.id() == u64::from(ino))?;
        let entry = list.remove(index);
        if list.is_empty() { state.ea_inode_cache.remove(&hash); }
        Some(entry)
    }

    /// Count the filesystem sectors charged to one EA value reference.
    /// Linux accounts the rounded value size against each referencing inode.
    /// # C: O(1) inode read
    pub(crate) fn ea_inode_sectors(&self, ino: u32) -> Result<u32, MountError> {
        let size = self.read_inode(ino)?.size;
        let blocks = size.div_ceil(self.sb.block_size as u64);
        Ok(blocks.saturating_mul(self.sb.sectors_per_block() as u64)
            .min(u32::MAX as u64) as u32)
    }

    /// Failed reclaim is recoverable only with a persistent orphan owner.
    /// # C: O(value mapping) final inode reclamation
    pub(super) fn reclaim_detached_ea_inode(&self, ino: u32) -> Result<(), MountError> {
        self.free_orphan_inode(ino).map_err(|error| {
            if self.has_data_journal() { error } else {
                self.filesystem_error(error, crate::mount::ErrorPhase::Cleanup, crate::mount::ErrorDisposition::Abort)
            }
        })
    }

    /// Drop one physical entry reference through the canonical orphan owner.
    /// # C: O(extent tree) for the last reference
    pub(crate) fn put_ea_inode(&self, ino: u32) -> Result<(), MountError> {
        let last = self.detach_ea_inode_reference(ino, &[], |_, _| Ok(()))?;
        if last { self.reclaim_detached_ea_inode(ino)?; }
        Ok(())
    }

    fn decrement_ea_reference(&self, ino: u32, bytes: &mut [u8]) -> Result<bool, MountError> {
        let refs = Self::ea_inode_refcount(bytes);
        if refs == 0 { return Err(MountError::BadBlock); }
        #[cfg(not(target_os = "oxide-kernel"))]
        self.check_inode_write_for_tests(ino)?;
        Self::set_ea_inode_refcount(bytes, refs - 1);
        if refs == 1 { bytes[0x1a..0x1c].fill(0); }
        crate::csum::stamp_inode_csum(&self.sb, ino, bytes);
        Ok(refs == 1)
    }

    /// Publish source retirement and the fresh value reference together. The
    /// result transfers last-reference reclamation to the ordinary inode owner.
    pub(super) fn detach_ea_inode_reference(&self, ino: u32, extra: &[(u64, usize)],
        mut modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<bool, MountError>
    {
        self.run_journaled(self.orphan_metadata_credits(&[ino], extra)?, |m| {
            let off = m.inode_byte_offset(ino)?;
            let last = core::cell::Cell::new(false);
            let waiting = core::cell::RefCell::new(None);
            let mut ranges = Vec::with_capacity(1 + extra.len());
            ranges.push((off, m.sb.inode_size as usize));
            ranges.extend_from_slice(extra);
            let needs_orphan = core::cell::Cell::new(false);
            let published = m.metadata_modify_ranges_if(&ranges, |index, bytes| {
                if index == 0 {
                    if Self::ea_inode_refcount(bytes) == 1 { needs_orphan.set(true); return Ok(()); }
                    m.decrement_ea_reference(ino, bytes)?;
                    Ok(())
                } else if needs_orphan.get() { Ok(()) } else { modify(index - 1, bytes) }
            }, || !needs_orphan.get())?;
            if published { m.mark_inode_dirty(ino, false); return Ok(false); }
            loop {
                last.set(false);
                let published = m.orphan_add_with_metadata_admitted(ino, &ranges, |index, bytes| {
                    if index != 0 {
                        return if waiting.borrow().is_none() { modify(index - 1, bytes) } else { Ok(()) };
                    }
                    let refs = Self::ea_inode_refcount(bytes);
                    if refs == 0 { return Err(MountError::BadBlock); }
                    if refs == 1 {
                        let entry = m.ea_inode_cache_remove(m.ea_inode_hash(bytes), ino);
                        if let Some(entry) = entry.filter(|entry| !entry.unused()) {
                            *waiting.borrow_mut() = Some(entry);
                            return Ok(());
                        }
                    }
                    last.set(m.decrement_ea_reference(ino, bytes)?);
                    Ok(())
                }, || last.get(), || waiting.borrow().is_none())?;
                if published { break; }
                let entry = waiting.borrow_mut().take().ok_or(MountError::BadBlock)?;
                entry.wait_unused();
            }
            m.mark_inode_dirty(ino, false);
            Ok(last.get())
        })
    }

    /// Read and validate a Linux large-xattr inode value. The inode is hidden,
    /// extent-backed storage; holes, size mismatches, flags, and hash changes
    /// are corruption rather than an empty xattr. # C: O(extent depth + bytes)
    pub(crate) fn read_ea_inode_value(&self, ino: u32, size: usize)
        -> Result<Vec<u8>, MountError>
    {
        let node = self.read_inode(ino)?;
        if node.mode & S_IFMT != S_IFREG || node.i_flags & EXT4_EA_INODE_FL == 0
            || node.size != size as u64 {
            return Err(MountError::BadBlock);
        }
        if size == 0 { return Ok(Vec::new()); }
        let blocks = (size as u64).div_ceil(self.sb.block_size as u64);
        if blocks > u32::MAX as u64 { return Err(MountError::BadBlock); }
        let mut data = self.read_file_range(&node, 0, blocks as u32)?;
        data.truncate(size);
        let stored = self.ea_inode_hash(&self.read_inode_bytes(ino)?.0);
        let want = crc::crc32c_update(self.sb.metadata_csum_seed(), &data);
        if stored != want { return Err(MountError::BadChecksum); }
        self.ea_inode_cache_insert(stored, ino);
        Ok(data)
    }

    /// Hash used in the hidden inode's atime field and xattr entry hash.
    /// # C: O(value length)
    pub(super) fn ea_inode_hash(&self, raw: &[u8]) -> u32 {
        u32::from_le_bytes([raw[I_ATIME], raw[I_ATIME + 1], raw[I_ATIME + 2], raw[I_ATIME + 3]])
    }

    /// Decode the persistent reference count carried by ctime/i_version.
    /// # C: O(1)
    pub(crate) fn ea_inode_refcount(raw: &[u8]) -> u64 {
        if raw.len() < I_VERSION_LO + 4 { return 0; }
        let lo = u32::from_le_bytes(raw[I_VERSION_LO..I_VERSION_LO + 4].try_into().unwrap()) as u64;
        let hi = if raw.len() >= I_CTIME + 4 {
            u32::from_le_bytes(raw[I_CTIME..I_CTIME + 4].try_into().unwrap()) as u64
        } else { 0 };
        (hi << 32) | lo
    }

    /// Encode a nonzero EA-inode reference count in the Linux raw inode.
    /// # C: O(1)
    pub(crate) fn set_ea_inode_refcount(raw: &mut [u8], refs: u64) {
        let refs = refs.min(EA_REF_MAX);
        raw[I_VERSION_LO..I_VERSION_LO + 4].copy_from_slice(&(refs as u32).to_le_bytes());
        raw[I_CTIME..I_CTIME + 4].copy_from_slice(&((refs >> 32) as u32).to_le_bytes());
    }
}
