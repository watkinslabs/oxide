use alloc::vec::Vec;

use crate::gdt;
use crate::inode::{self, Inode, InodeError};

use super::{Mount, MountError};
use super::io::read_byte_range;

impl Mount {
    /// Read inode `ino` (1-indexed) from disk.
    /// # C: O(1) I/O + O(1) parse
    #[inline(never)]
    pub fn read_inode(&self, ino: u32) -> Result<Inode, MountError> {
        #[cfg(not(target_os = "oxide-kernel"))]
        if self.should_fail_inode_read_for_tests() { return Err(MountError::BlockIo); }
        let (group, idx) = gdt::locate_inode(&self.sb, ino)?;
        let gdt_bytes = self.read_gdt_bytes()?;
        let gd = gdt::parse_descriptor(&gdt_bytes, group, &self.sb)?;
        let off_in_table = (idx as u64) * (self.sb.inode_size as u64);
        let byte_off = gd.inode_table * (self.sb.block_size as u64) + off_in_table;
        let ra = self.behaviour().inode_readahead_blks;
        if ra != 0 {
            let bs = self.sb.block_size as u64;
            // Linux ext4_iget does not readahead inode-table blocks belonging
            // only to the never-used tail (`bg_itable_unused`).  On lazy
            // initialized groups those blocks are deliberately not valid
            // inode contents yet, so warming them wastes I/O and cache space.
            let itable_unused = u64::from(gdt::itable_unused(&gdt_bytes, group, &self.sb))
                .min(u64::from(self.sb.inodes_per_group));
            let live_inodes = u64::from(self.sb.inodes_per_group).saturating_sub(itable_unused);
            let table_blocks = (live_inodes
                .saturating_mul(u64::from(self.sb.inode_size))
                .saturating_add(bs - 1)) / bs;
            let target = off_in_table / bs;
            let aligned = target & !(u64::from(ra) - 1);
            let start = gd.inode_table.saturating_add(aligned);
            let end = core::cmp::min(start.saturating_add(u64::from(ra)),
                                     gd.inode_table.saturating_add(table_blocks));
            if end > start {
                let target_cached = self.state.lock().metadata_cache.contains_key(
                    &(gd.inode_table + target));
                if !target_cached {
                    self.prefetch_metadata_blocks_async(start, (end - start) as u32);
                }
            }
        }
        let buf = self.read_meta_byte_range(byte_off, self.sb.inode_size as usize)?;
        // metadata_csum verify on read (Linux ext4_inode_csum_verify → EFSBADCRC):
        // refuse a slot whose stored i_checksum does not match a recompute rather
        // than silently trusting corrupt bytes. No-op without metadata_csum.
        if !crate::csum::verify_inode_csum(&self.sb, ino, &buf) {
            super::first_csum_failure(b"inode", ino as u64, byte_off);
            return Err(MountError::BadChecksum);
        }
        let mut node = match Inode::parse(&buf, &self.sb) {
            Ok(node) => node,
            Err(error) => {
                #[cfg(feature = "debug-fillverify")]
                {
                    klog::write_raw(b"[FILLVERIFY] inode-parse failed ino=");
                    klog::write_dec_u64(ino as u64);
                    klog::write_raw(b" byte-off=");
                    klog::write_hex_u64(byte_off);
                    klog::write_raw(b" got=");
                    klog::write_dec_u64(buf.len() as u64);
                    klog::write_raw(b" need=");
                    klog::write_dec_u64(self.sb.inode_size as u64);
                    klog::write_raw(b" why=");
                    let label: &'static [u8] = match error {
                        InodeError::BadLen => b"bad-len",
                        InodeError::BadExtentMagic => b"bad-extent-magic",
                        InodeError::TooManyExtents => b"too-many-extents",
                    };
                    klog::write_raw(label);
                    klog::write_raw(b"\n");
                }
                return Err(MountError::Inode(error));
            }
        };
        node.ino = ino; // stamp so dir/extent-block verify can key the inode seed
        Ok(node)
    }

    /// Read the data of `inode`'s `file_blk`-th logical block.
    /// Walks the extent tree top-down: at depth=0 finds a leaf
    /// extent and returns its data; at depth>0 finds the child
    /// extent_idx whose subtree covers `file_blk`, reads the
    /// child block (extent_header + records), recurses.
    /// v1 supports up to depth=2 (one level of interior nodes
    /// + leaves); deeper trees surface DepthUnsupported.
    /// # C: O(depth × log N) — small constant in practice
    pub fn read_file_block(&self, inode: &Inode, file_blk: u32) -> Result<Vec<u8>, MountError> {
        if inode.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            let bs = self.sb.block_size as usize;
            let mut block = alloc::vec![0u8; bs];
            let off = file_blk as usize * bs;
            let data = super::inline::read_inline_data(self, inode, off, bs)?;
            block[..data.len()].copy_from_slice(&data);
            return Ok(block);
        }
        // Directory blocks are journaled metadata. Linux readers observe the
        // buffer-cache/shadow copy immediately after a namespace transaction;
        // bypassing it and reading the device directly exposes the old `..`
        // entry until checkpoint, which is incorrect for same-mount callers.
        if inode.is_dir() { return self.read_file_block_meta(inode, file_blk); }
        match self.resolve_pblock(inode, file_blk) {
            Ok(phys) => {
                self.read_inode_data_blocks(inode, phys, 1)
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

    /// Read up to `n_blks` file blocks starting at `first_blk`, coalescing each
    /// physically-contiguous mapping extent into ONE device read — the
    /// fault-readahead primitive. A run within one written extent is a single
    /// `submit_sync` (a contiguous executable/library = one device op for the
    /// whole window). Holes/unwritten blocks read as zeros. Returns exactly
    /// `n_blks * block_size` bytes. # C: O(extents in range) device reads
    pub(crate) fn read_file_range(&self, inode: &Inode, first_blk: u32, n_blks: u32)
        -> Result<Vec<u8>, MountError>
    {
        let bs = self.sb.block_size as usize;
        if inode.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            let len = (n_blks as usize).checked_mul(bs).ok_or(MountError::BlockIo)?;
            let mut out = alloc::vec![0u8; len];
            let data = super::inline::read_inline_data(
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
                    let run = run.min(end - blk).max(1);
                    // The two sources of BlockIo here answer to different
                    // subsystems — the extent tree and the device — and the
                    // caller collapses both into one label, so each says which
                    // it was.
                    #[cfg(feature = "debug-faultcost")]
                    let data_t0 = pmm::faultcost::stamp();
                    let data = match self.read_inode_data_blocks(inode, phys, run)
                        .inspect_err(|_| super::super::rootfs::framecache::fill_err(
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
                    super::super::rootfs::framecache::fill_err(b"extent-resolve", inode.ino, blk as u64);
                    return Err(e);
                }
            }
        }
        #[cfg(feature = "debug-faultcost")]
        pmm::faultcost::note_fill_read_parts(extent_ns, dataio_ns);
        Ok(out)
    }

    /// Like `resolve_pblock` but also returns how many CONTIGUOUS file blocks
    /// (physically contiguous, within the mapping extent) start at `file_blk` —
    /// the span the readahead reader can fetch in ONE device op. # C: O(depth)
    pub(crate) fn resolve_pblock_run(&self, inode: &Inode, file_blk: u32)
        -> Result<(u64, u32), MountError>
    {
        self.lookup_block_run(inode, file_blk, false)
    }

    pub(crate) fn lookup_block_run(&self, inode: &Inode, file_blk: u32, include_unwritten: bool)
        -> Result<(u64, u32), MountError>
    {
        if inode.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return self.resolve_indirect_pblock(inode, file_blk).map(|p| (p, 1));
        }
        let i_block = &inode.i_block;
        let hdr = inode::parse_extent_header(i_block)?;
        if hdr.depth == 0 { return self.leaf_pblock_run_inline(i_block, &hdr, file_blk, include_unwritten); }
        let (_, buf, leaf) = self.external_leaf(inode, hdr, file_blk)?;
        self.leaf_pblock_run_slice(&buf, &leaf, file_blk, include_unwritten)
    }

    pub(crate) fn external_leaf(&self, inode: &Inode, hdr: inode::ExtentHeader, file_blk: u32)
        -> Result<(u64, alloc::sync::Arc<Vec<u8>>, inode::ExtentHeader), MountError>
    {
        if hdr.depth > inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::CorruptExtentTree); }
        let mut expected_depth = hdr.depth;
        let mut child_lba = self.find_child_for(&inode.i_block, &hdr, file_blk)?;
        loop {
            let buf = self.read_metadata_block_shared(child_lba)?;
            if inode.ino != 0
                && !crate::csum::verify_extent_block_csum(&self.sb, inode.ino, inode.generation, &buf)
            {
                super::first_csum_failure(b"extent", inode.ino as u64, child_lba);
                return Err(MountError::BadChecksum);
            }
            let chdr = inode::parse_extent_header_slice(&buf)?;
            if !inode::extent_child_depth_ok(expected_depth, chdr.depth) {
                return Err(MountError::CorruptExtentTree);
            }
            expected_depth = chdr.depth;
            if chdr.depth == 0 { return Ok((child_lba, buf, chdr)); }
            child_lba = self.find_child_for_slice(&buf, &chdr, file_blk)?;
        }
    }

    fn leaf_pblock_run_inline(&self, i_block: &[u8; inode::I_BLOCK_LEN],
                              hdr: &inode::ExtentHeader, file_blk: u32, include_unwritten: bool) -> Result<(u64, u32), MountError> {
        for i in 0..hdr.entries {
            let e = inode::parse_inline_extent(i_block, hdr, i).ok_or(MountError::BlockIo)?;
            if file_blk >= e.block && file_blk - e.block < e.real_len() {
                if e.is_unwritten() && !include_unwritten { return Err(MountError::NotFound); }
                let off = file_blk - e.block;
                let phys = e.start_lba() + off as u64;
                let run = e.real_len() - off;
                self.check_inode_blocks(phys, run as u64)?;
                return Ok((phys, run));
            }
        }
        Err(MountError::NotFound)
    }

    fn leaf_pblock_run_slice(&self, buf: &[u8], hdr: &inode::ExtentHeader, file_blk: u32, include_unwritten: bool)
        -> Result<(u64, u32), MountError>
    {
        for i in 0..hdr.entries {
            let e = inode::parse_inline_extent_slice(buf, hdr, i).ok_or(MountError::BlockIo)?;
            if file_blk >= e.block && file_blk - e.block < e.real_len() {
                if e.is_unwritten() && !include_unwritten { return Err(MountError::NotFound); }
                let off = file_blk - e.block;
                let phys = e.start_lba() + off as u64;
                let run = e.real_len() - off;
                self.check_inode_blocks(phys, run as u64)?;
                return Ok((phys, run));
            }
        }
        Err(MountError::NotFound)
    }

    /// Map a file-logical block → physical LBA by descending the extent
    /// tree from the inode `i_block` through ANY number of interior levels
    /// (depth 0..=5 per the ext4 spec — Linux `ext4_ext_binsearch`/
    /// `ext4_find_extent`). Replaces the old depth-0/1/2 hand-unroll that
    /// returned `DepthUnsupported` past depth 2.
    /// # C: O(depth) block I/Os + O(entries) per level
    pub(crate) fn resolve_pblock(&self, inode: &Inode, file_blk: u32)
        -> Result<u64, MountError>
    {
        if inode.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return self.resolve_indirect_pblock(inode, file_blk);
        }
        let i_block = &inode.i_block;
        let hdr = inode::parse_extent_header(i_block)?;
        if hdr.depth == 0 {
            return self.leaf_pblock_inline(i_block, &hdr, file_blk);
        }
        if hdr.depth > inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::CorruptExtentTree); }
        // ext4 keeps every leaf at the same level, so each interior node's
        // child is exactly one level shallower. Track the expected depth and
        // require it to strictly decrease — a node that doesn't is a corrupt
        // (potentially cyclic) tree, and descending it would loop forever doing
        // block I/O (DoS / uninterruptible D-state). Bounds the walk to
        // `hdr.depth` (≤ EXT4_MAX_EXTENT_DEPTH) iterations.
        let mut expected_depth = hdr.depth;
        let mut child_lba = self.find_child_for(i_block, &hdr, file_blk)?;
        loop {
            // Read interior nodes through the shadow-coherent metadata path, not
            // raw `read_byte_range`: an in-flight journal scope keeps freshly
            // written extent blocks in `state.shadow` before they hit disk, so a
            // raw read mid-transaction would see stale bytes.
            let buf = self.read_metadata_block_shared(child_lba)?;
            // External extent block carries an owned metadata_csum tail; verify
            // it against the per-inode seed (skip when ino unset, e.g. journal
            // inode built before stamping). No-op without the metadata_csum feat.
            if inode.ino != 0
                && !crate::csum::verify_extent_block_csum(&self.sb, inode.ino, inode.generation, &buf)
            {
                super::first_csum_failure(b"extent", inode.ino as u64, child_lba);
                return Err(MountError::BadChecksum);
            }
            let chdr = inode::parse_extent_header_slice(&buf)?;
            if !inode::extent_child_depth_ok(expected_depth, chdr.depth) {
                return Err(MountError::CorruptExtentTree);
            }
            expected_depth = chdr.depth;
            if chdr.depth == 0 {
                return self.leaf_pblock_slice(&buf, &chdr, file_blk);
            }
            child_lba = self.find_child_for_slice(&buf, &chdr, file_blk)?;
        }
    }

    /// Leaf (depth-0) lookup against the inline i_block → physical LBA.
    fn leaf_pblock_inline(&self, i_block: &[u8; inode::I_BLOCK_LEN],
                          hdr: &inode::ExtentHeader, file_blk: u32) -> Result<u64, MountError> {
        for i in 0..hdr.entries {
            let e = inode::parse_inline_extent(i_block, hdr, i).ok_or(MountError::BlockIo)?;
            if file_blk >= e.block && file_blk - e.block < e.real_len() {
                if e.is_unwritten() { return Err(MountError::NotFound); }
                let phys = e.start_lba() + (file_blk - e.block) as u64;
                self.check_inode_blocks(phys, 1)?;
                return Ok(phys);
            }
        }
        Err(MountError::NotFound)
    }

    /// Leaf (depth-0) lookup against a child block slice → physical LBA.
    fn leaf_pblock_slice(&self, buf: &[u8], hdr: &inode::ExtentHeader, file_blk: u32)
        -> Result<u64, MountError>
    {
        for i in 0..hdr.entries {
            let e = inode::parse_inline_extent_slice(buf, hdr, i).ok_or(MountError::BlockIo)?;
            if file_blk >= e.block && file_blk - e.block < e.real_len() {
                if e.is_unwritten() { return Err(MountError::NotFound); }
                let phys = e.start_lba() + (file_blk - e.block) as u64;
                self.check_inode_blocks(phys, 1)?;
                return Ok(phys);
            }
        }
        Err(MountError::NotFound)
    }

    /// Inline-i_block idx walk (depth>0).
    fn find_child_for(&self, i_block: &[u8; inode::I_BLOCK_LEN],
                      hdr: &inode::ExtentHeader, file_blk: u32)
        -> Result<u64, MountError>
    {
        let mut best: Option<inode::ExtentIdx> = None;
        for i in 0..hdr.entries {
            let idx = inode::parse_extent_idx(i_block, hdr, i)
                .ok_or(MountError::NotFound)?;
            if idx.block <= file_blk {
                match best {
                    Some(b) if b.block >= idx.block => {}
                    _ => best = Some(idx),
                }
            }
        }
        best.map(|b| b.leaf_lba()).ok_or(MountError::NotFound)
    }

    fn find_child_for_slice(&self, buf: &[u8], hdr: &inode::ExtentHeader, file_blk: u32)
        -> Result<u64, MountError>
    {
        let mut best: Option<inode::ExtentIdx> = None;
        for i in 0..hdr.entries {
            let idx = inode::parse_extent_idx_slice(buf, hdr, i)
                .ok_or(MountError::NotFound)?;
            if idx.block <= file_blk {
                match best {
                    Some(b) if b.block >= idx.block => {}
                    _ => best = Some(idx),
                }
            }
        }
        best.map(|b| b.leaf_lba()).ok_or(MountError::NotFound)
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
    /// the shadow buffer if a scope holds a copy.
    /// # C: O(N_extents) walk + 1 block I/O (or shadow hit)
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
                        (0..run).all(|i| state.metadata_cache.contains_key(&(phys + u64::from(i))))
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

    /// Convert the UNWRITTEN extent covering logical block `file_blk` to a
    /// written (initialized) extent, in place. Linux `fallocate` leaves
    /// preallocated ranges as "unwritten" extents (`len` top bit set / `len >
    /// 32768`) whose backing blocks may hold arbitrary on-disk bytes but which
    /// READ as zeros; a write into such a range must make the not-yet-written
    /// blocks read as their true zero value AND flip the extent to initialized
    /// so the write persists and is visible on read. Our own fallocate is eager
    /// (never produces unwritten extents), but a PREBUILT rootfs image
    /// (mkfs/fallocate on real Linux) carries them — notably systemd-journald's
    /// preallocated `system.journal`, whose mmap writeback failed with
    /// `NotFound` (`leaf_pblock_*` rejects unwritten) before this path,
    /// re-dirtying the page forever and silently losing every log line.
    ///
    /// Strategy: zero the WHOLE extent's blocks on disk (so blocks the caller
    /// does not overwrite still read as zeros — the unwritten-read contract),
    /// then clear the unwritten flag in the extent record and persist it (inode
    /// i_block for depth 0, the covering leaf block for depth>0). No split
    /// needed; matches our eager-fallocate model. No-op when `file_blk` already
    /// maps to a written extent or a hole. MUST run inside a `run_journaled`
    /// scope (write_at does): the flag-clear stages in the shadow and commits
    /// atomically; block zeroing is direct data I/O sequenced before the commit.
    /// # C: O(real_len) zero I/O + O(depth) walk + O(1) metadata persist
    /// Read `(i_flags, i_generation)` for `ino`; `i_flags` drives the htree
    /// (`EXT4_INDEX_FL`) branch; the generation keys the dir-block metadata_csum.
    /// # C: O(1) I/O
    pub fn inode_flags_gen(&self, ino: u32) -> Result<(u32, u32), MountError> {
        let (raw, _) = self.read_inode_bytes(ino)?;
        let flags = u32::from_le_bytes([raw[0x20], raw[0x21], raw[0x22], raw[0x23]]);
        let gen   = u32::from_le_bytes([raw[0x64], raw[0x65], raw[0x66], raw[0x67]]);
        Ok((flags, gen))
    }
}
