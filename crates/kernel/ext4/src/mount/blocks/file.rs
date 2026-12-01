use alloc::vec::Vec;
use crate::inode::{self, Inode, InodeError};
use crate::mount::io::read_byte_range;
use crate::{Mount, MountError};

impl Mount {
    /// Read one logical file block, including sparse and inline data.
    /// # C: O(depth × entries + block size)
    pub fn read_file_block(&self, inode: &Inode, file_blk: u32) -> Result<Vec<u8>, MountError> {
        self.read_file_block_crypt(inode, file_blk, None)
    }

    /// Read one logical file block as plaintext under its canonical fscrypt info. # C: O(depth + block size)
    pub(crate) fn read_file_block_crypt(&self, inode: &Inode, file_blk: u32,
        crypt: Option<&fscrypt::Info>) -> Result<Vec<u8>, MountError> {
        if inode.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            let bs = self.sb.block_size as usize;
            let mut block = alloc::vec![0u8; bs];
            let off = file_blk as usize * bs;
            let data = crate::mount::inline::read_inline_data(self, inode, off, bs)?;
            block[..data.len()].copy_from_slice(&data);
            return Ok(block);
        }
        // Directory blocks are journaled metadata. Linux readers observe the
        // buffer-cache/running_buffers copy immediately after a namespace transaction;
        // bypassing it and reading the device directly exposes the old `..`
        // entry until checkpoint, which is incorrect for same-mount callers.
        if inode.is_dir() { return self.read_file_block_meta(inode, file_blk); }
        match self.resolve_pblock(inode, file_blk) {
            Ok(phys) => {
                self.read_plain_data_blocks(inode, phys, file_blk, 1, crypt)
            }
            // A hole (no extent) OR an UNWRITTEN (fallocate-preallocated) block
            // reads as zeros — Linux sparse/unwritten file-data semantics. This
            // keeps `read_file_block` a transparent file-data primitive so no
            // caller must special-case unwritten extents.
            Err(MountError::NotFound) => Ok(alloc::vec![0u8; self.sb.block_size as usize]),
            Err(e) => Err(e),
        }
    }

    /// Read the current transaction image when file data is journaled; a
    /// partial overwrite must preserve preceding writes before checkpoint.
    /// # C: O(blocks)
    fn read_inode_data_blocks(&self, inode: &Inode, phys: u64, blocks: u32) -> Result<Vec<u8>, MountError> {
        let bs = self.sb.block_size as usize;
        if !self.inode_data_mode(inode.mode, inode.i_flags).journals_data() {
            return read_byte_range(&*self.dev, phys * bs as u64, blocks as usize * bs);
        }
        if blocks == 1 { return self.read_metadata_block(phys); }
        let mut data = Vec::with_capacity(blocks as usize * bs);
        for index in 0..blocks { data.extend_from_slice(&self.read_metadata_block_shared(phys + u64::from(index))?); }
        Ok(data)
    }

    /// Read mapped file contents as plaintext, selecting software or block-layer crypto once. # C: O(blocks)
    fn read_plain_data_blocks(&self, inode: &Inode, phys: u64, logical: u32, blocks: u32,
        crypt: Option<&fscrypt::Info>) -> Result<Vec<u8>, MountError> {
        let Some(info) = crypt else { return self.read_inode_data_blocks(inode, phys, blocks) };
        let bs = u64::from(self.sb.block_size);
        if self.inode_data_mode(inode.mode, inode.i_flags).journals_data() {
            return Err(MountError::BlockIo);
        }
        if info.uses_inline_crypto() {
            let dev_bs = u64::from(self.dev.block_size());
            let byte = phys.checked_mul(bs).ok_or(MountError::BlockIo)?;
            let len = u64::from(blocks).checked_mul(bs).ok_or(MountError::BlockIo)?;
            if dev_bs == 0 || byte % dev_bs != 0 || len % dev_bs != 0 {
                return Err(MountError::BlockIo);
            }
            let count = u32::try_from(len / dev_bs).map_err(|_| MountError::BlockIo)?;
            let first_unit = u64::from(logical) * bs / info.data_unit_size() as u64;
            let ctx = info.crypt_ctx(first_unit).ok_or(MountError::BlockIo)?;
            let mut req = block::BlockRequest::new_read(byte / dev_bs, count, self.dev.block_size())
                .with_crypt(ctx);
            block::crypto::submit_sync(&*self.dev, &mut req).map_err(|_| MountError::BlockIo)?;
            return Ok(req.buffer);
        }
        let mut data = self.read_inode_data_blocks(inode, phys, blocks)?;
        let first_unit = u64::from(logical) * bs / info.data_unit_size() as u64;
        info.crypt_contents(first_unit, &mut data, false).map_err(MountError::Fscrypt)?;
        Ok(data)
    }

    /// Read up to `n_blks` file blocks starting at `first_blk`, coalescing each
    /// physically-contiguous mapping extent into ONE device read — the
    /// fault-readahead primitive. A run within one written extent is a single
    /// `submit_sync` (a contiguous executable/library = one device op for the
    /// whole window). Holes/unwritten blocks read as zeros. Returns exactly
    /// `n_blks * block_size` bytes. # C: O(extents in range) device reads
    pub(crate) fn read_file_range(&self, inode: &Inode, first_blk: u32, n_blks: u32)
        -> Result<Vec<u8>, MountError>
    { self.read_file_range_crypt(inode, first_blk, n_blks, None) }

    /// Coalesced range read, decrypting only mapped runs and leaving holes zero.
    /// # C: O(extents in range) device reads + O(mapped bytes)
    pub(crate) fn read_file_range_crypt(&self, inode: &Inode, first_blk: u32, n_blks: u32,
        crypt: Option<&fscrypt::Info>) -> Result<Vec<u8>, MountError>
    {
        let bs = self.sb.block_size as usize;
        if inode.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            let len = (n_blks as usize).checked_mul(bs).ok_or(MountError::BlockIo)?;
            let mut out = alloc::vec![0u8; len];
            let data = crate::mount::inline::read_inline_data(
                self, inode, (first_blk as usize).checked_mul(bs).ok_or(MountError::BlockIo)?, len,
            )?;
            out[..data.len()].copy_from_slice(&data);
            return Ok(out);
        }
        let mut out = alloc::vec![0u8; (n_blks as usize) * bs]; // holes stay zero
        let end = first_blk.saturating_add(n_blks);
        let mut blk = first_blk;
        #[cfg(feature = "debug-faultcost")]
        let mut extent_ns = 0u64;
        #[cfg(feature = "debug-faultcost")]
        let mut dataio_ns = 0u64;
        while blk < end {
            #[cfg(feature = "debug-faultcost")]
            let resolve_t0 = pmm::faultcost::stamp();
            match self.resolve_pblock_run(inode, blk) {
                Ok((phys, run)) => {
                    #[cfg(feature = "debug-faultcost")]
                    { extent_ns = extent_ns.saturating_add(pmm::faultcost::stamp().saturating_sub(resolve_t0)); }
                    let mut run = run.min(end - blk).max(1);
                    if let Some(info) = crypt {
                        run = u32::try_from(info.limit_io_blocks(u64::from(blk), u64::from(run)))
                            .map_err(|_| MountError::BlockIo)?.max(1);
                    }
                    // The two sources of BlockIo here answer to different
                    // subsystems — the extent tree and the device — and the
                    // caller collapses both into one label, so each says which
                    // it was.
                    #[cfg(feature = "debug-faultcost")]
                    let data_t0 = pmm::faultcost::stamp();
                    let data = match self.read_plain_data_blocks(inode, phys, blk, run, crypt)
                        .inspect_err(|_| crate::rootfs::framecache::fill_err(
                            b"run-read", inode.ino, blk as u64))
                    {
                        Ok(data) => data,
                        Err(error) => {
                            #[cfg(feature = "debug-faultcost")]
                            pmm::faultcost::note_fill_read_parts(
                                extent_ns.saturating_add(pmm::faultcost::stamp().saturating_sub(resolve_t0)),
                                dataio_ns.saturating_add(pmm::faultcost::stamp().saturating_sub(data_t0)),
                            );
                            return Err(error);
                        }
                    };
                    #[cfg(feature = "debug-faultcost")]
                    { dataio_ns = dataio_ns.saturating_add(pmm::faultcost::stamp().saturating_sub(data_t0)); }
                    let dst = (blk - first_blk) as usize * bs;
                    let n = data.len().min(out.len() - dst);
                    out[dst..dst + n].copy_from_slice(&data[..n]);
                    blk += run;
                }
                Err(MountError::NotFound) => {
                    #[cfg(feature = "debug-faultcost")]
                    { extent_ns = extent_ns.saturating_add(pmm::faultcost::stamp().saturating_sub(resolve_t0)); }
                    blk += 1;
                } // hole/unwritten → stays zero
                Err(e) => {
                    #[cfg(feature = "debug-faultcost")]
                    pmm::faultcost::note_fill_read_parts(
                        extent_ns.saturating_add(pmm::faultcost::stamp().saturating_sub(resolve_t0)),
                        dataio_ns,
                    );
                    crate::rootfs::framecache::fill_err(b"extent-resolve", inode.ino, blk as u64);
                    return Err(e);
                }
            }
        }
        #[cfg(feature = "debug-faultcost")]
        pmm::faultcost::note_fill_read_parts(extent_ns, dataio_ns);
        Ok(out)
    }

    /// Write `data` (one filesystem block) back to `file_blk`'s
    /// physical extent. **In-place only** — does not allocate
    /// new extents, does not grow the file, does not journal.
    /// `data.len()` must equal `sb.block_size`. Phase 7b minimum;
    /// allocation + journaling (JBD2) ride alongside the full
    /// `docs/17` RW path.
    /// # C: O(N_extents) extent walk + O(1) block I/O
    pub fn write_file_block(
        &self,
        inode:    &Inode,
        file_blk: u32,
        data:     &[u8],
    ) -> Result<(), MountError> {
        if data.len() != self.sb.block_size as usize {
            return Err(MountError::Inode(InodeError::BadLen));
        }
        if inode.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return Err(MountError::NotExtents);
        }
        let phys = self.resolve_pblock(inode, file_blk)?;
        let byte_off = phys * (self.sb.block_size as u64);
        self.write_data_byte_range(self.inode_data_mode(inode.mode, inode.i_flags), byte_off, data)
    }

    /// Shadow-aware companion to `read_file_block`: walks the
    /// extent tree to find the physical LBA, then reads it via
    /// the running_buffers buffer if a scope holds a copy.
    /// # C: O(N_extents) walk + 1 block I/O (or running_buffers hit)
    pub fn read_file_block_meta(&self, inode: &Inode, file_blk: u32)
        -> Result<Vec<u8>, MountError>
    {
        let phys = self.resolve_pblock(inode, file_blk)?;
        self.read_metadata_block(phys)
    }

    /// Shared-buffer companion for metadata readers that only inspect a file
    /// block. This preserves the Linux buffer-head shape: `sb_bread()` returns
    /// the cached block to the parser, rather than copying a full filesystem
    /// block into a temporary `Vec` for every lookup.
    /// # C: O(N_extents) extent walk + 1 shared cache lookup
    pub(crate) fn read_file_block_meta_shared(&self, inode: &Inode, file_blk: u32)
        -> Result<alloc::sync::Arc<Vec<u8>>, MountError>
    {
        let phys = self.resolve_pblock(inode, file_blk)?;
        self.read_metadata_block_shared(phys)
    }

    /// Warm a bounded logical file-block window through the canonical metadata
    /// cache. Only physically contiguous written runs are submitted, so a
    /// sparse or fragmented directory never causes unrelated blocks to enter
    /// the cache. This is the directory equivalent of Linux's bounded lookup
    /// readahead: lookup still reads and validates each block synchronously,
    /// while the next blocks can arrive through the existing cache owner.
    /// # C: O(extent depth + window) enqueue + O(window) worker I/O
    pub(crate) fn prefetch_file_blocks_async(&self, inode: &Inode, first_blk: u32, n_blks: u32) {
        let end = first_blk.saturating_add(n_blks);
        let mut blk = first_blk;
        while blk < end {
            let span = match self.resolve_pblock_run(inode, blk) {
                Ok((phys, run)) => {
                    let run = run.min(end - blk).max(1);
                    let all_cached = {
                        let state = self.state.lock();
                        (0..run).all(|i| state.metadata_image(phys + u64::from(i)).is_some())
                    };
                    if !all_cached { self.prefetch_metadata_blocks_async(phys, run); }
                    run
                }
                // Holes and unwritten extents read as zero and have no device
                // bytes to warm. Advance one block and preserve the caller's
                // ordinary read semantics.
                Err(MountError::NotFound) => 1,
                Err(_) => 1,
            };
            blk = blk.saturating_add(span);
        }
    }

    /// Like `write_file_block` but routes through `metadata_write`
    /// — the block being written is part of a metadata-fs structure
    /// (e.g. a directory's data block) and must be journaled when
    /// a journal scope is open.
    /// # C: O(N_extents) walk + 1 block I/O (or staging)
    pub fn write_file_block_meta(
        &self,
        inode:    &Inode,
        file_blk: u32,
        data:     &[u8],
    ) -> Result<(), MountError> {
        if data.len() != self.sb.block_size as usize {
            return Err(MountError::Inode(InodeError::BadLen));
        }
        let phys = self.resolve_pblock(inode, file_blk)?;
        let byte_off = phys * (self.sb.block_size as u64);
        self.metadata_write(byte_off, data)
    }
}
