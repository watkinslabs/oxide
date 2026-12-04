//! Hosted persistent-memory block device with one canonical byte aperture.

use alloc::sync::Arc;
use block::{BlockDevice, BlockError, BlockOp, BlockRequest, DaxRegion, KResult};

const SECTOR_BYTES: u32 = 512;

/// Test device whose block requests and direct mappings address the same
/// contiguous PMM allocation. The allocation lives for the test process so a
/// device PFN cannot return to the buddy allocator while a DAX PTE exists.
pub struct DaxDisk {
    base_pa: u64,
    size_bytes: u64,
}

impl DaxDisk {
    /// Copy one power-of-two-sized filesystem image into a device aperture.
    pub fn from_image(image: &[u8]) -> Arc<Self> {
        assert!(!image.is_empty() && image.len().is_power_of_two());
        assert_eq!(image.len() % hal::PAGE_SIZE_BYTES as usize, 0);
        let pages = image.len() / hal::PAGE_SIZE_BYTES as usize;
        let order = pmm::Order(pages.trailing_zeros() as u8);
        let base_pa = pmm::setup::alloc_contig(order).expect("contiguous DAX aperture");
        let dst = pmm::setup::frame_ptr(base_pa).expect("DAX aperture HHDM");
        // SAFETY: alloc_contig owns image.len() contiguous bytes at base_pa;
        // image is a distinct live source and the allocation stays retained.
        unsafe { core::ptr::copy_nonoverlapping(image.as_ptr(), dst, image.len()); }
        Arc::new(Self { base_pa, size_bytes: image.len() as u64 })
    }

    /// Snapshot the device-owned aperture for an independent media checker.
    pub fn snapshot(&self) -> alloc::vec::Vec<u8> {
        let src = pmm::setup::frame_ptr(self.base_pa).expect("DAX aperture HHDM");
        let mut out = alloc::vec![0u8; self.size_bytes as usize];
        // SAFETY: the retained aperture covers out.len() readable bytes and
        // out owns a distinct initialized destination of exactly that size.
        unsafe { core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len()); }
        out
    }

    fn range(&self, req: &BlockRequest) -> KResult<(usize, usize)> {
        let off = req.start_block.checked_mul(u64::from(SECTOR_BYTES))
            .ok_or(BlockError::Einval)?;
        let len = u64::from(req.len_blocks).checked_mul(u64::from(SECTOR_BYTES))
            .ok_or(BlockError::Einval)?;
        let end = off.checked_add(len).ok_or(BlockError::Einval)?;
        if end > self.size_bytes { return Err(BlockError::Eio); }
        Ok((off as usize, len as usize))
    }

    fn byte_ptr(&self, off: usize) -> KResult<*mut u8> {
        let base = pmm::setup::frame_ptr(self.base_pa).ok_or(BlockError::Eio)?;
        // SAFETY: range validates every caller's offset against size_bytes;
        // the contiguous aperture begins at base and remains retained.
        Ok(unsafe { base.add(off) })
    }
}

impl BlockDevice for DaxDisk {
    fn block_size(&self) -> u32 { SECTOR_BYTES }

    fn dax_region(&self) -> Option<DaxRegion> {
        Some(DaxRegion {
            base_pa: self.base_pa,
            size_bytes: self.size_bytes,
            partition_offset: 0,
            synchronous: true,
        })
    }

    fn capacity_blocks(&self) -> u64 { self.size_bytes / u64::from(SECTOR_BYTES) }

    fn submit_sync(&self, req: &mut BlockRequest) -> KResult<()> {
        let (off, len) = self.range(req)?;
        let ptr = self.byte_ptr(off)?;
        match req.op {
            BlockOp::Read => {
                if req.buffer.len() != len { return Err(BlockError::Einval); }
                // SAFETY: range validated the aperture and request buffer;
                // device source and owned request destination do not overlap.
                unsafe { core::ptr::copy_nonoverlapping(ptr, req.buffer.as_mut_ptr(), len); }
            }
            BlockOp::Write => {
                if req.buffer.len() != len { return Err(BlockError::Einval); }
                // SAFETY: range validated the aperture and request buffer;
                // owned request source and device destination do not overlap.
                unsafe { core::ptr::copy_nonoverlapping(req.buffer.as_ptr(), ptr, len); }
            }
            BlockOp::WriteZeroes { .. } | BlockOp::Discard => {
                if !req.buffer.is_empty() { return Err(BlockError::Einval); }
                // SAFETY: range validated len bytes starting at ptr inside the
                // exclusively retained test-device physical aperture.
                unsafe { core::ptr::write_bytes(ptr, 0, len); }
            }
            BlockOp::Flush => {
                if len != 0 || !req.buffer.is_empty() { return Err(BlockError::Einval); }
            }
        }
        Ok(())
    }

    fn flush(&self) -> KResult<()> { Ok(()) }
}
