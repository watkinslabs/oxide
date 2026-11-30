use crate::inode::{self, I_BLOCK_LEN};
use crate::mount::{Mount, MountError};
use crate::jbd2::StagedBlock;
use alloc::vec::Vec;
#[cfg(not(target_os = "oxide-kernel"))]
use core::sync::atomic::Ordering;

impl Mount {
    pub(super) fn persist_inode_after_append(
        &self, ino: u32, ino_bytes: &mut alloc::vec::Vec<u8>, _ino_byte_off: u64,
        i_block: &[u8; I_BLOCK_LEN], new_size: u64, new_i_blocks: u32, path: Vec<StagedBlock>, retired_leaf: Option<u64>,
    ) -> Result<(), MountError> {
        ino_bytes[0x28..0x28 + I_BLOCK_LEN].copy_from_slice(i_block);
        ino_bytes[0x04..0x08].copy_from_slice(&((new_size & 0xFFFF_FFFF) as u32).to_le_bytes());
        ino_bytes[0x6C..0x70].copy_from_slice(&((new_size >> 32) as u32).to_le_bytes());
        let prev_i_blocks = u32::from_le_bytes([ino_bytes[0x1C], ino_bytes[0x1D], ino_bytes[0x1E], ino_bytes[0x1F]]);
        ino_bytes[0x1C..0x20].copy_from_slice(&new_i_blocks.to_le_bytes());
        if let Err(e) = self.write_inode_and_path(ino, ino_bytes, true, path, retired_leaf) {
            return Err(self.rollback_i_blocks_delta(ino, new_i_blocks, prev_i_blocks, e));
        }
        Ok(())
    }

    /// Locate an inode slot without reading or copying its contents.
    /// # C: O(1) descriptor lookup
    pub(crate) fn inode_byte_offset(&self, ino: u32) -> Result<u64, MountError> {
        let (group, index) = crate::gdt::locate_inode(&self.sb, ino)?;
        let descriptor = self.group_desc(group)?;
        Ok(descriptor.inode_table * u64::from(self.sb.block_size)
            + u64::from(index) * u64::from(self.sb.inode_size))
    }

    /// Read the raw on-disk inode slot bytes for `ino`. Returns the
    /// bytes + the byte offset they were read from (so the caller
    /// can write the mutated buffer back to the same slot).
    /// # C: O(1) I/O
    pub fn read_inode_bytes(&self, ino: u32) -> Result<(Vec<u8>, u64), MountError> {
        let byte_off = self.inode_byte_offset(ino)?;
        let bytes = self.read_meta_byte_range(byte_off, self.sb.inode_size as usize)?;
        Ok((bytes, byte_off))
    }

    /// Write a freshly-mutated inode-bytes slot back to disk. Stamps
    /// the metadata_csum (`i_checksum_lo`/`_hi`) before writing so the
    /// slot is valid for stock Linux/e2fsck (no-op without the feature).
    /// # C: O(inode_size) csum + O(1) I/O
    pub fn write_inode_bytes(&self, ino: u32, bytes: &[u8]) -> Result<(), MountError> {
        self.write_inode_bytes_kind(ino, bytes, false)
    }

    pub(crate) fn write_inode_bytes_data(&self, ino: u32, bytes: &[u8]) -> Result<(), MountError> {
        self.write_inode_bytes_kind(ino, bytes, true)
    }

    fn write_inode_bytes_kind(&self, ino: u32, bytes: &[u8], datasync: bool) -> Result<(), MountError> {
        self.write_inode_and_path(ino, bytes, datasync, Vec::new(), None)
    }

    #[cfg(not(target_os = "oxide-kernel"))]
    pub(crate) fn check_inode_write_for_tests(&self, ino: u32) -> Result<(), MountError> {
        if self.faults.next_inode_write.swap(false, Ordering::AcqRel) { return Err(MountError::BlockIo); }
        if self.faults.inode_write_ino.load(Ordering::Acquire) == ino {
            let n = self.faults.inode_write_ino_after.load(Ordering::Acquire);
            if n == 1 {
                self.faults.inode_write_ino_after.store(0, Ordering::Release);
                self.faults.inode_write_ino.store(0, Ordering::Release);
                return Err(MountError::BlockIo);
            }
            if n > 1 {
                let _ = self.faults.inode_write_ino_after.compare_exchange(
                    n,
                    n - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
        {
            let n = self.faults.inode_write_after.load(Ordering::Acquire);
            if n != 0 {
                if n == 1 {
                    self.faults.inode_write_after.store(0, Ordering::Release);
                    return Err(MountError::BlockIo);
                }
                let _ = self.faults.inode_write_after.compare_exchange(n, n - 1, Ordering::AcqRel, Ordering::Acquire);
            }
        }
        Ok(())
    }

    pub(super) fn write_inode_and_path(&self, ino: u32, bytes: &[u8], datasync: bool, mut path: Vec<StagedBlock>, retired_leaf: Option<u64>)
        -> Result<(), MountError>
    {
        #[cfg(not(target_os = "oxide-kernel"))]
        self.check_inode_write_for_tests(ino)?;
        let byte_off = self.inode_byte_offset(ino)?;
        if bytes.len() != self.sb.inode_size as usize {
            return Err(MountError::Inode(inode::InodeError::BadLen));
        }
        let mut owned = bytes.to_vec();
        crate::csum::stamp_inode_csum(&self.sb, ino, &mut owned);
        // Inode bytes are metadata — route through journaled path.
        if let Some(leaf) = retired_leaf {
            debug_assert!(path.is_empty());
            self.free_block_with_inode(leaf, Some((byte_off, &owned)))?;
        } else if path.is_empty() {
            self.metadata_write(byte_off, &owned)?;
        } else {
            let bs = u64::from(self.sb.block_size);
            let lba = byte_off / bs;
            let inner = (byte_off % bs) as usize;
            let mut lbas: Vec<_> = path.iter().map(|block| block.target_lba).collect();
            lbas.push(lba);
            lbas.sort_unstable();
            if lbas.windows(2).any(|w| w[0] == w[1]) { return Err(MountError::CorruptExtentTree); }
            let _guards = self.metadata_write_guards_for_lbas(&lbas);
            #[cfg(not(target_os = "oxide-kernel"))]
            if self.should_fail_metadata_write_for_tests() { return Err(MountError::BlockIo); }
            let mut image = self.read_metadata_block(lba)?;
            image.get_mut(inner..inner + owned.len()).ok_or(MountError::BadBlock)?.copy_from_slice(&owned);
            path.push(StagedBlock { target_lba: lba, data: image });
            self.publish_prepared_metadata(path)?;
        }
        self.mark_inode_dirty(ino, datasync);
        Ok(())
    }

    /// Stamp the `ext4_extent_tail` csum into an external extent
    /// block buffer and write it (journaled). The inline i_block
    /// extent root has no tail — it rides the inode csum — so this
    /// is only for allocated leaf/interior blocks.
    /// # C: O(bs) csum + 1 block I/O
    pub(crate) fn write_extent_block(&self, ino: u32, gen: u32, lba: u64, buf: &mut Vec<u8>)
        -> Result<(), MountError>
    {
        self.prepare_extent_block(ino, gen, buf)?;
        self.metadata_write(lba * u64::from(self.sb.block_size), buf)
    }

    pub(super) fn stage_extent_block(&self, path: &mut Vec<StagedBlock>, ino: u32, gen: u32,
        lba: u64, mut data: Vec<u8>) -> Result<(), MountError>
    {
        self.prepare_extent_block(ino, gen, &mut data)?;
        #[cfg(not(target_os = "oxide-kernel"))]
        if self.should_fail_metadata_write_for_tests() { return Err(MountError::BlockIo); }
        path.push(StagedBlock { target_lba: lba, data });
        Ok(())
    }

    pub(super) fn prepare_extent_block(&self, ino: u32, gen: u32, buf: &mut [u8]) -> Result<(), MountError> {
        let _ = ino;
        #[cfg(not(target_os = "oxide-kernel"))]
        if self.faults.next_extent_write.swap(false, Ordering::AcqRel) { return Err(MountError::BlockIo); }
        #[cfg(not(target_os = "oxide-kernel"))]
        {
            let left = self.faults.extent_write_after.load(Ordering::Acquire);
            if left != 0 && self.faults.extent_write_after.fetch_sub(1, Ordering::AcqRel) == 1 {
                return Err(MountError::BlockIo);
            }
        }
        crate::csum::stamp_extent_block_csum(&self.sb, ino, gen, buf);
        Ok(())
    }

    /// Read this inode's on-disk `i_generation` (csum keying input).
    /// # C: O(1)
    pub(super) fn inode_generation(ino_bytes: &[u8]) -> u32 {
        u32::from_le_bytes([ino_bytes[0x64], ino_bytes[0x65], ino_bytes[0x66], ino_bytes[0x67]])
    }

    /// Group containing a given physical block. Inverse of
    /// `group_first_block`.
    /// # C: O(1)
    pub fn group_of_block(&self, phys: u64) -> u32 {
        let bpg = self.sb.blocks_per_group as u64;
        if bpg == 0 { return 0; }
        let rel = phys.saturating_sub(self.sb.first_data_block as u64);
        (rel / bpg) as u32
    }
}
