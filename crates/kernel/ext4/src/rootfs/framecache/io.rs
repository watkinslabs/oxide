use super::*;

impl Ext4FrameStore {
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
            if !self.dirty.lock().contains(&idx) {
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
            if want == 0 { break; }
            // SAFETY: pa is an inode-owned frame kept alive for this read by
            // the inode's reference; [pgoff, pgoff+want) ⊆ [0, PG); dst slice
            // is distinct from the HHDM mirror.
            unsafe { core::ptr::copy_nonoverlapping(base.add(pgoff), dst[written..].as_mut_ptr(), want); }
            written += want;
            self.unlock_cache_page(pa);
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
    pub(crate) fn write_buffered(&self, inode: &vfs::Inode, off: u64, src: &[u8], immediate: bool)
        -> KResult<usize>
    {
        let mut done = 0usize;
        while done < src.len() {
            let cur = off.checked_add(done as u64).ok_or(VfsError::Einval)?;
            let offset = (cur % PG as u64) as usize;
            let mut chunk = (PG - offset).min(src.len() - done);
            if immediate {
                // Each allocated block can carry a successful prefix even if
                // the following block would cross the filesystem reserve.
                let bs = self.st.mount.sb.block_size as usize;
                chunk = chunk.min(bs - (cur % bs as u64) as usize);
            }
            match self.write_buffered_chunk(inode, cur, &src[done..done + chunk], immediate) {
                Ok(()) => done += chunk,
                Err(_) if done != 0 => break,
                Err(err) => return Err(err),
            }
        }
        Ok(done)
    }

    fn write_buffered_chunk(&self, inode: &vfs::Inode, off: u64, src: &[u8], immediate: bool)
        -> KResult<()>
    {
        let end = off.checked_add(src.len() as u64).ok_or(VfsError::Einval)?;
        let idx = off / PG as u64;
        let offset = (off % PG as u64) as usize;
        if immediate {
            self.invalidate_inode_cache();
            self.st.mount.prepare_nodelalloc(self.ino, off, src.len())
                .map_err(|e| super::super::fserror::report(&self.st, e))?;
        }
        let pa = self.lock_cache_page(idx)?;
        let result = (|| {
            let base = pmm::setup::frame_ptr(pa).ok_or(VfsError::Eio)?;
            self.mark_dirty(idx);
            // SAFETY: the page lock pins this frame, and the caller split the
            // source at the page boundary. The source and frame do not alias.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), base.add(offset), src.len()); }
            super::super::inode::publish_size_max(inode, end);
            Ok(())
        })();
        self.unlock_cache_page(pa);
        result
    }
}
