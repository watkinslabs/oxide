use alloc::{vec, vec::Vec};
use crate::gdt;
use crate::mount::{GroupDesc, Mount, MountError};
use crate::mount::core::gdt_byte_offset_for;

impl Mount {
    /// Byte offset of the GDT on disk. Block 2 for 1 KiB-block
    /// images (block 0 = boot, block 1 = sb), block 1 otherwise
    /// (block 0 contains pad + sb at offset 1024).
    /// # C: O(1)
    pub fn gdt_byte_offset(&self) -> u64 {
        gdt_byte_offset_for(&self.sb, self.superblock_offset())
    }

    /// Look up the `n`-th group descriptor.
    /// # C: O(1)
    pub fn group_desc(&self, n: u32) -> Result<GroupDesc, MountError> {
        self.group_desc_with_unused(n).map(|(descriptor, _)| descriptor)
    }

    /// Read one descriptor and its readahead bound from one canonical image.
    /// No reader lock or parsed cache competes with metadata publication.
    /// # C: O(1) canonical buffer lookup, no descriptor payload copy
    pub(crate) fn group_desc_with_unused(&self, n: u32) -> Result<(GroupDesc, u32), MountError> {
        let size = usize::from(gdt::desc_size_for(&self.sb));
        let bs = u64::from(self.sb.block_size);
        let offset = u64::from(n).checked_mul(size as u64).ok_or(gdt::GdtError::BadLen)?;
        let groups = self.group_count();
        let len = self.state.lock().gdt_len as u64;
        if n >= groups || size == 0 || bs == 0
            || offset.checked_add(size as u64).is_none_or(|end| end > len) {
            return Err(gdt::GdtError::BadLen.into());
        }
        let block = u32::try_from(offset / bs).map_err(|_| gdt::GdtError::BadLen)?;
        let start = (offset % bs) as usize;
        let physical = self.gdt_block_byte_offset(block);
        let bytes = self.read_metadata_block_shared(physical / bs)?;
        let slot = bytes.get(start..start + size).ok_or(gdt::GdtError::BadLen)?;
        Ok((gdt::parse_descriptor_slot(slot, &self.sb)?, gdt::itable_unused_slot(slot, &self.sb)?))
    }

    /// Read the group-descriptor table from the canonical metadata-buffer
    /// source. Each MetadataEntry.current supplies the visible immutable image;
    /// running/checkpoint membership retains its publication lifetime.
    /// # C: O(GDT blocks)
    pub(crate) fn read_gdt_bytes(&self) -> Result<Vec<u8>, MountError> {
        let len = {
            let s = self.state.lock();
            s.gdt_len
        };
        let bs = u64::from(self.sb.block_size);
        let blocks = (len as u64).div_ceil(bs);
        if self.sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0 {
            return self.read_meta_byte_range(self.gdt_byte_offset(), len);
        }
        let mut out = vec![0u8; len];
        for block in 0..blocks {
            let off = self.gdt_block_byte_offset(block as u32);
            let bytes = self.read_meta_byte_range(off, bs as usize)?;
            let lo = (block * bs) as usize;
            let hi = core::cmp::min(lo + bs as usize, len);
            out[lo..hi].copy_from_slice(&bytes[..hi - lo]);
        }
        Ok(out)
    }
}

#[cfg(test)]
#[path = "tests/descriptors.rs"]
mod tests;
