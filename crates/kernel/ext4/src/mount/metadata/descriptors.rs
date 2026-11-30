use alloc::{vec, vec::Vec};
use crate::gdt;
use crate::mount::{GroupDesc, Mount, MountError};
use crate::mount::core::{gdt_block_byte_offset_for, gdt_byte_offset_for};

impl Mount {
    /// Byte offset of the GDT on disk. Block 2 for 1 KiB-block
    /// images (block 0 = boot, block 1 = sb), block 1 otherwise
    /// (block 0 contains pad + sb at offset 1024).
    /// # C: O(1)
    pub fn gdt_byte_offset(&self) -> u64 { gdt_byte_offset_for(&self.sb) }

    /// Look up the `n`-th group descriptor.
    /// # C: O(1)
    pub fn group_desc(&self, n: u32) -> Result<GroupDesc, MountError> {
        let gdt = self.read_gdt_bytes()?;
        Ok(gdt::parse_descriptor(&gdt, n, &self.sb)?)
    }

    /// Read the group-descriptor table from the canonical metadata-buffer
    /// source. The transaction shadow wins over clean cache bytes, exactly as
    /// a JBD2-attached buffer head does.
    /// # C: O(GDT blocks)
    pub(crate) fn read_gdt_bytes(&self) -> Result<Vec<u8>, MountError> {
        let len = {
            let s = self.state.lock();
            s.gdt_len
        };
        let bs = u64::from(self.sb.block_size);
        let blocks = (len as u64).div_ceil(bs);
        if self.sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0 {
            return self.read_meta_byte_range(gdt_byte_offset_for(&self.sb), len);
        }
        let mut out = vec![0u8; len];
        for block in 0..blocks {
            let off = gdt_block_byte_offset_for(&self.sb, block as u32);
            let bytes = self.read_meta_byte_range(off, bs as usize)?;
            let lo = (block * bs) as usize;
            let hi = core::cmp::min(lo + bs as usize, len);
            out[lo..hi].copy_from_slice(&bytes[..hi - lo]);
        }
        Ok(out)
    }
}
