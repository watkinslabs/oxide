use super::*;

pub(crate) enum SourceWrite {
    Written(usize),
    Fault,
}

/// Bound one buffered-write transaction. Once delayed allocation covers the
/// complete range, the page is the ownership unit: Linux locks one folio in
/// `ext4_da_write_begin` and prepares all of its filesystem blocks beneath
/// that lock. Allocation and immediate-write paths retain block granularity so
/// an allocation failure can still return the prefix completed before it.
/// # C: O(1)
#[inline]
fn buffered_write_chunk_len(off: u64, remaining: usize, block_size: usize,
    block_granular: bool) -> usize
{
    let page_left = PG - (off % PG as u64) as usize;
    let mut len = remaining.min(page_left);
    if block_granular {
        len = len.min(block_size - (off % block_size as u64) as usize);
    }
    len
}

impl Ext4FrameStore {
    /// Pin and lock a published cache page for buffered I/O. The resident hit
    /// lookup acquires the transient object pin under the same index lock;
    /// only a miss enters the fill path. # C: O(log N) hit
    pub(super) fn lock_cache_page(&self, idx: u64) -> KResult<u64> {
        loop {
            let resident = {
                let pages = self.pages.lock();
                pages.get(&idx).map(|page| {
                    // SAFETY: `pages` keeps the published object reference live
                    // until this transient I/O reference has been acquired.
                    unsafe { pmm::setup::inc_object_ref(page.pa); }
                    page.pa
                })
            };
            let Some(pa) = resident else { self.ensure_page(idx)?; continue; };
            // The transient pin prevents PFN reuse. Every store removal clears
            // the publication bit before retiring its index entry. PMM locks
            // and tests that bit through one resolved metadata pointer, so a
            // true result is the exact entry observed above without a second
            // resident-index or PageMeta traversal.
            match pmm::setup::lock_file_cache_page(pa) {
                Some(true) => return Ok(pa),
                Some(false) => {}
                None => {
                    // SAFETY: validation failed before taking a lock. Release
                    // exactly the transient reference acquired above.
                    unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(pa); }
                    return Err(VfsError::Eio);
                }
            }
            let _ = pmm::setup::unlock_page(pa);
            // SAFETY: release the transient non-PTE pin acquired above.
            unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(pa); }
        }
    }

    /// Finish one `lock_cache_page` transaction. # C: O(1)
    pub(super) fn unlock_cache_page(&self, pa: u64) {
        let _ = pmm::setup::unlock_page(pa);
        // SAFETY: exactly matches the transient non-PTE pin from lock_cache_page.
        unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(pa); }
    }

    /// Zero initialized mappings through the canonical plaintext page cache.
    /// Holes and unwritten extents already read as zero and stay uninstantiated.
    /// Caller holds mapping exclusion exclusively. # C: O(mapped blocks)
    pub(crate) fn zero_mapped_range(&self, start: u64, end: u64) -> KResult<()> {
        if start >= end { return Ok(()); }
        let raw = self.st.mount.read_inode(self.ino)
            .map_err(|e| super::super::fserror::report(&self.st, e))?;
        let bs = u64::from(self.st.mount.sb.block_size);
        let mut pos = start;
        while pos < end {
            let block = pos / bs;
            let block_end = end.min((block + 1).saturating_mul(bs));
            let logical = u32::try_from(block).map_err(|_| VfsError::Efbig)?;
            match self.st.mount.resolve_pblock_run(&raw, logical) {
                Ok(_) => {}
                Err(crate::MountError::NotFound) => { pos = block_end; continue; }
                Err(e) => return Err(super::super::fserror::report(&self.st, e)),
            }
            let idx = pos / PG as u64;
            let offset = (pos % PG as u64) as usize;
            let count = (block_end - pos) as usize;
            let pa = self.lock_cache_page(idx)?;
            let result: KResult<()> = (|| {
                let base = pmm::setup::frame_ptr(pa).ok_or(VfsError::Eio)?;
                self.mark_dirty(idx, self.dirty_mask(pos, block_end));
                // SAFETY: the canonical cache page is pinned and page-locked;
                // this block-bounded range stays within its containing page.
                unsafe { core::ptr::write_bytes(base.add(offset), 0, count); }
                Ok(())
            })();
            self.unlock_cache_page(pa);
            result?;
            pos = block_end;
        }
        Ok(())
    }

    /// Read-side fill (read(2) / mmap read-fault): copy bytes from the frame
    /// store starting at file offset `off` into `dst`. Short read past i_size;
    /// holes read as zero. Byte-identical to `RootfsState::read_cached`.
    /// # C: O(dst.len)
    pub(crate) fn read_framed(&self, off: u64, dst: &mut [u8]) -> KResult<usize> {
        // Buffered writes publish the in-core i_size before delayed writeback
        // updates the ext4 inode, so the in-core `self.size` IS the authoritative
        // read size — no per-call on-disk inode read (that uncached device read
        // is the executable/library demand-fault bottleneck; ensure_page reads
        // the inode only on a genuine page miss now).
        let total = self.size.load(Ordering::Acquire);
        let mut written = 0usize;
        while written < dst.len() {
            let cur = off + written as u64;
            if cur >= total { break; }
            let idx = cur / PG as u64;
            let pgoff = (cur % PG as u64) as usize;
            let pa = self.lock_cache_page(idx)
                .inspect_err(|_| super::fill_err(b"lock-cache-page", self.ino, idx))?;
            let Some(base) = pmm::setup::frame_ptr(pa) else {
                super::fill_err(b"frame-ptr-none", self.ino, idx);
                self.unlock_cache_page(pa);
                return Err(VfsError::Eio);
            };
            // DIAG (debug-fillverify): a clean page must still match its fill-time
            // checksum; a mismatch = something wrote the cached frame since fill.
            #[cfg(feature = "debug-fillverify")]
            if !self.dirty.lock().contains_key(&idx) {
                if let Some(&want) = self.sums.lock().get(&idx) {
                    let got = debug::page_sum(base);
                    if got != want {
                        klog::write_raw(b"[FRAME-CORRUPT] ino=");
                        klog::write_dec_u64(self.ino as u64);
                        klog::write_raw(b" idx=");
                        klog::write_dec_u64(idx);
                        klog::write_raw(b" want=");
                        klog::write_hex_u64(want);
                        klog::write_raw(b" got=");
                        klog::write_hex_u64(got);
                        klog::write_raw(b"\n");
                        self.sums.lock().insert(idx, got);
                    }
                }
            }
            let want = (dst.len() - written).min(PG - pgoff).min((total - cur) as usize);
            // SAFETY: lock_cache_page holds a transient object reference and
            // the PMM page lock. The bounded source and caller's dst are disjoint.
            unsafe { core::ptr::copy_nonoverlapping(base.add(pgoff), dst[written..].as_mut_ptr(), want); }
            written += want;
            self.unlock_cache_page(pa);
        }
        Ok(written)
    }

    /// Buffered read into a deferred destination. Cache bytes go straight to
    /// userspace and a destination fault returns the successful prefix. # C: O(len)
    pub(crate) fn read_framed_destination(&self, off: u64,
        destination: &mut dyn vfs::ReadDestination, len: usize) -> KResult<usize> {
        let total = self.size.load(Ordering::Acquire);
        let mut written = 0usize;
        while written < len {
            let cur = off.checked_add(written as u64).ok_or(VfsError::Einval)?;
            if cur >= total { break; }
            let idx = cur / PG as u64;
            let pgoff = (cur % PG as u64) as usize;
            let pa = self.lock_cache_page(idx)
                .inspect_err(|_| super::fill_err(b"lock-cache-page", self.ino, idx))?;
            let Some(base) = pmm::setup::frame_ptr(pa) else {
                super::fill_err(b"frame-ptr-none", self.ino, idx);
                self.unlock_cache_page(pa);
                return Err(VfsError::Eio);
            };
            let want = (len - written).min(PG - pgoff).min((total - cur) as usize);
            // SAFETY: the cache page is pinned and page-locked for this copy.
            let source = unsafe { core::slice::from_raw_parts(base.add(pgoff), want) };
            let copied = destination.copy_from_atomic(source);
            written += copied;
            self.unlock_cache_page(pa);
            if copied < want {
                if let Err(error) = destination.fault_in(want - copied) {
                    return if written == 0 { Err(error) } else { Ok(written) };
                }
            }
        }
        Ok(written)
    }

    /// Buffered `write(2)` (Linux `generic_perform_write`): copy `src` into the
    /// inode's page frames and tag them dirty — NO synchronous disk I/O. A
    /// partial or growing page is faulted in from disk first (RMW / zero-fill
    /// past EOF) so untouched bytes survive; the authoritative in-memory `size`
    /// grows to cover the write. Data reaches disk lazily via `writeback`
    /// (fsync/msync/sync/inode-drop). Replaces the old per-write `write_at`
    /// write-through, which cost one synchronous block RMW + inode round-trip
    /// per write(2) (systemd-hwdb-update: ~11.6k writes ≈ 56s). # C: O(src.len)
    pub(crate) fn write_buffered(&self, inode: &vfs::Inode, off: u64, src: &[u8], immediate: Option<&sched::rwsem::RwSemReadGuard<'_, ()>>)
        -> KResult<usize>
    {
        let end = off.checked_add(src.len() as u64).ok_or(VfsError::Einval)?;
        let bs = u64::from(self.st.mount.sb.block_size);
        let reserved = self.delayed.covers(off / bs..end.div_ceil(bs));
        let disk = if immediate.is_some() || src.is_empty() || reserved { None } else {
            Some(self.st.mount.read_inode(self.ino).map_err(|e| super::super::fserror::report(&self.st, e))?)
        };
        let mut done = 0usize;
        while done < src.len() {
            let cur = off.checked_add(done as u64).ok_or(VfsError::Einval)?;
            // Each newly allocated block can carry a successful prefix even
            // if the following block would cross the filesystem reserve.
            // A fully reserved delayed-write range has no such boundary and
            // owns its cache page once, like Linux's folio transaction.
            let chunk = buffered_write_chunk_len(cur, src.len() - done,
                self.st.mount.sb.block_size as usize,
                immediate.is_some() || disk.is_some());
            match self.write_buffered_chunk(inode, cur, &src[done..done + chunk], immediate, disk.as_ref()) {
                Ok(()) => done += chunk,
                Err(_) if done != 0 => break,
                Err(err) => return Err(err),
            }
        }
        Ok(done)
    }

    /// Buffered write from a deferred source. Resident bytes land directly in
    /// the locked cache page; a zero-byte atomic copy reports `Fault` so the
    /// caller can release every filesystem lock before faulting the range in.
    /// # C: O(len)
    pub(crate) fn write_buffered_source(&self, inode: &vfs::Inode, off: u64,
        source: &mut dyn vfs::WriteSource, len: usize,
        immediate: Option<&sched::rwsem::RwSemReadGuard<'_, ()>>) -> KResult<SourceWrite>
    {
        let end = off.checked_add(len as u64).ok_or(VfsError::Einval)?;
        let bs = u64::from(self.st.mount.sb.block_size);
        let reserved = self.delayed.covers(off / bs..end.div_ceil(bs));
        let disk = if immediate.is_some() || len == 0 || reserved { None } else {
            Some(self.st.mount.read_inode(self.ino).map_err(|e| super::super::fserror::report(&self.st, e))?)
        };
        let mut done = 0usize;
        while done < len {
            let cur = off.checked_add(done as u64).ok_or(VfsError::Einval)?;
            let chunk = buffered_write_chunk_len(cur, len - done,
                self.st.mount.sb.block_size as usize,
                immediate.is_some() || disk.is_some());
            let copied = self.write_buffered_source_chunk(inode, cur, source, chunk,
                immediate, disk.as_ref())?;
            if copied == 0 {
                return Ok(if done == 0 { SourceWrite::Fault } else { SourceWrite::Written(done) });
            }
            source.advance(copied);
            done += copied;
            if copied < chunk { break; }
        }
        Ok(SourceWrite::Written(done))
    }

    fn write_buffered_source_chunk(&self, inode: &vfs::Inode, off: u64,
        source: &dyn vfs::WriteSource, len: usize,
        immediate: Option<&sched::rwsem::RwSemReadGuard<'_, ()>>,
        disk: Option<&crate::Inode>) -> KResult<usize>
    {
        let end = off.checked_add(len as u64).ok_or(VfsError::Einval)?;
        let idx = off / PG as u64;
        let offset = (off % PG as u64) as usize;
        if let Some(activation) = immediate { self.prepare_immediate(off, len, activation)?; }
        let pa = self.lock_cache_page(idx)?;
        let result = (|| {
            let base = pmm::setup::frame_ptr(pa).ok_or(VfsError::Eio)?;
            if let Some(raw) = disk { self.reserve_delayed_range(raw, off, end)?; }
            // SAFETY: the page lock pins this frame and the range stays inside
            // the cache page. Atomic usercopy cannot enter the VM resolver.
            let dst = unsafe { core::slice::from_raw_parts_mut(base.add(offset), len) };
            let copied = source.copy_into(dst)?;
            if copied != 0 {
                let copied_end = off.checked_add(copied as u64).ok_or(VfsError::Einval)?;
                self.mark_dirty(idx, self.dirty_mask(off, copied_end));
                // Ordinary overwrites already lie beneath the authoritative
                // VFS i_size. Enter the three-owner growth publication only
                // when this write extends that boundary.
                if copied_end > inode.size() {
                    super::super::inode::publish_size_max(inode, copied_end);
                }
            }
            Ok(copied)
        })();
        self.unlock_cache_page(pa);
        result
    }

    fn write_buffered_chunk(&self, inode: &vfs::Inode, off: u64, src: &[u8], immediate: Option<&sched::rwsem::RwSemReadGuard<'_, ()>>, disk: Option<&crate::Inode>)
        -> KResult<()>
    {
        let end = off.checked_add(src.len() as u64).ok_or(VfsError::Einval)?;
        let idx = off / PG as u64;
        let offset = (off % PG as u64) as usize;
        if let Some(activation) = immediate {
            self.prepare_immediate(off, src.len(), activation)?;
        }
        let pa = self.lock_cache_page(idx)?;
        let result = (|| {
            let base = pmm::setup::frame_ptr(pa).ok_or(VfsError::Eio)?;
            if let Some(raw) = disk { self.reserve_delayed_range(raw, off, end)?; }
            self.mark_dirty(idx, self.dirty_mask(off, end));
            // SAFETY: the page lock pins this frame, and the caller split the
            // source at the page boundary. The source and frame do not alias.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), base.add(offset), src.len()); }
            // Keep the hot overwrite on the page-cache path; only extenders
            // must synchronize store, private-data and VFS inode sizes.
            if end > inode.size() {
                super::super::inode::publish_size_max(inode, end);
            }
            Ok(())
        })();
        self.unlock_cache_page(pa);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::{buffered_write_chunk_len, PG};

    #[test]
    fn reserved_write_owns_each_page_once_on_small_block_filesystem() {
        assert_eq!(buffered_write_chunk_len(0, PG, 1024, false), PG);
        assert_eq!(buffered_write_chunk_len(512, PG, 1024, false), PG - 512);
    }

    #[test]
    fn allocation_write_preserves_block_prefix_boundary() {
        assert_eq!(buffered_write_chunk_len(0, PG, 1024, true), 1024);
        assert_eq!(buffered_write_chunk_len(512, PG, 1024, true), 512);
    }
}

impl Ext4FrameStore {
    /// Acquire a priced handle before the mapping semaphore. A contended
    /// semaphore never holds journal capacity while waiting for its owner.
    /// # C: O(mapping estimates + admission waits)
    pub(crate) fn lock_write_window(&self, off: u64, limit: usize)
        -> Result<(usize, crate::mount::JournalScope<'_>, sched::rwsem::RwSemWriteGuard<'_, ()>, sched::rwsem::RwSemReadGuard<'_, ()>), crate::MountError> {
        let m = &self.st.mount;
        loop {
            let (len, credits, activation) = {
                // SAFETY: no journal handle or page lock is held while pricing.
                let _mapping = unsafe { self.invalidate_lock.read() };
                let Some(activation) = m.quota_activation.try_read() else {
                    drop(_mapping);
                    // SAFETY: no mapping or handle held while quota activation finishes.
                    drop(unsafe { m.quota_activation.read() });
                    continue;
                };
                let (len, credits) = m.write_credit_window(self.ino, off, limit)?;
                (len, credits, activation)
            };
            let handle = m.begin_journal(credits)?;
            if let Some(mapping) = self.invalidate_lock.try_write() {
                let needed = m.write_credits(self.ino, off, len)?;
                let extra = crate::JournalCredits::new(needed.metadata.saturating_sub(credits.metadata),
                    needed.revokes.saturating_sub(credits.revokes));
                if extra == crate::JournalCredits::ZERO || m.try_extend_journal(extra)? {
                    return Ok((len, handle, mapping, activation));
                }
                continue;
            }
            drop(handle);
            drop(activation);
            // SAFETY: wait without a handle, then price the current mapping.
            drop(unsafe { self.invalidate_lock.write() });
        }
    }

    fn prepare_immediate(&self, off: u64, len: usize, activation: &sched::rwsem::RwSemReadGuard<'_, ()>) -> KResult<()> {
        let m = &self.st.mount;
        let transfer = crate::extent_rw::delalloc::Conversion::new(m, self, activation);
        let result = m.run_journaled_joined(|m| {
            m.prepare_nodelalloc(self.ino, off, len, &transfer)?;
            transfer.finish_quota()
        });
        result.map_err(|e| super::super::fserror::report(&self.st, e))
    }

    pub(super) fn dirty_mask(&self, off: u64, end: u64) -> u8 {
        let granule = u64::from(self.st.mount.sb.block_size).min(PG as u64);
        let first = (off % PG as u64) / granule;
        let last = ((end - 1) % PG as u64) / granule;
        ((1u8 << (last - first + 1)) - 1) << first
    }

    pub(super) fn reserve_delayed_range(&self, raw: &crate::Inode, off: u64, end: u64) -> KResult<()> {
        let m = &self.st.mount;
        let bs = u64::from(m.sb.block_size);
        let inline = raw.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0;
        if inline && crate::mount::inline::fits(m, self.ino, end.max(self.size.load(Ordering::Acquire)))
            .map_err(|e| super::super::fserror::report(&self.st, e))? { return Ok(()); }
        let mut holes = [0; PG / 1024 + 1];
        let mut count = usize::from(inline && off / bs != 0 && (raw.size != 0 || self.dirty.lock().contains_key(&0)));
        for block in off / bs..end.div_ceil(bs) {
            if self.delayed.contains(block) { continue; }
            let logical = u32::try_from(block).map_err(|_| VfsError::Efbig)?;
            if !inline {
                match m.lookup_block_run(raw, logical, true) {
                    Ok(_) => continue,
                    Err(crate::MountError::NotFound) => {}
                    Err(e) => return Err(super::super::fserror::report(&self.st, e)),
                }
            }
            holes[count] = block;
            count += 1;
        }
        self.delayed.reserve(m, raw, &holes[..count], m.data_reserve_flags(self.ino))
            .map_err(|e| super::super::fserror::report(&self.st, e))
    }
}

impl Ext4FrameStore {
    pub(crate) fn page_mkwrite(&self, _inode: &vfs::InodeRef, off: u64, immediate: Option<&sched::rwsem::RwSemReadGuard<'_, ()>>) -> KResult<()> {
        let idx = off / PG as u64;
        let pa = self.lock_cache_page(idx)?;
        let start = idx * PG as u64;
        let end = self.size.load(Ordering::Acquire).min(start + PG as u64);
        if end <= start { self.unlock_cache_page(pa); return Err(VfsError::Eio); }
        let result = (|| {
            if let Some(activation) = immediate {
                self.prepare_immediate(start, (end - start) as usize, activation)?;
            } else {
                let raw = self.st.mount.read_inode(self.ino).map_err(|e| super::super::fserror::report(&self.st, e))?;
                self.reserve_delayed_range(&raw, start, end)?;
            }
            self.mark_dirty(idx, self.dirty_mask(start, end));
            Ok(())
        })();
        self.unlock_cache_page(pa);
        result
    }

}
