// Mapping queries combine persistent mappings and this inode's delayed intervals.
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use vfs::{FiemapExtent, KResult, VfsError};
use vfs::file_ops::HoleOrData;
use vfs::inode::{FIEMAP_EXTENT_DATA_INLINE, FIEMAP_EXTENT_DELALLOC, FIEMAP_EXTENT_LAST,
    FIEMAP_EXTENT_MERGED, FIEMAP_EXTENT_NOT_ALIGNED, FIEMAP_EXTENT_UNKNOWN, FIEMAP_EXTENT_UNWRITTEN};
use super::{Ext4FrameStore, PG};

impl Ext4FrameStore {
    fn mappings(&self) -> KResult<Vec<FiemapExtent>> {
        let m = &self.st.mount;
        let err = |e| super::super::fserror::report(&self.st, e);
        let raw = m.read_inode(self.ino).map_err(err)?;
        let bs = u64::from(m.sb.block_size);
        let pending = self.delayed.ranges();
        let mut runs = Vec::new();
        if raw.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0 {
            if pending.is_empty() {
                let length = self.size.load(Ordering::Acquire);
                if length != 0 {
                    let (_, slot) = m.read_inode_bytes(self.ino).map_err(err)?;
                    runs.push(FiemapExtent { logical: 0, length, physical: slot + 0x28,
                        flags: FIEMAP_EXTENT_DATA_INLINE | FIEMAP_EXTENT_NOT_ALIGNED });
                }
            }
        } else {
            let legacy = raw.i_flags & crate::inode::EXT4_EXTENTS_FL == 0;
            runs.extend(m.collect_inode_phys_extents(&raw).map_err(err)?.into_iter().map(|r| FiemapExtent {
                logical: u64::from(r.logical) * bs, physical: r.phys * bs, length: u64::from(r.len) * bs,
                flags: if r.unwritten { FIEMAP_EXTENT_UNWRITTEN } else if legacy { FIEMAP_EXTENT_MERGED } else { 0 },
            }));
        }
        if pending.is_empty() { return Ok(runs); }
        let mut physical = runs.into_iter().peekable();
        let mut combined = Vec::with_capacity(physical.len() + pending.len());
        for interval in pending {
            let logical = interval.start * bs;
            while physical.peek().is_some_and(|p| p.logical < logical) {
                combined.push(physical.next().unwrap());
            }
            combined.push(FiemapExtent { logical, physical: 0, length: (interval.end - interval.start) * bs,
                flags: FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_UNKNOWN });
        }
        combined.extend(physical);
        Ok(combined)
    }

    pub(crate) fn fiemap(&self, start: u64, len: u64, emit: &mut dyn FnMut(FiemapExtent) -> bool) -> KResult<()> {
        // SAFETY: a query can sleep while walking inode and extent metadata.
        let _mapping = unsafe { self.invalidate_lock.read() };
        let mut runs = self.mappings()?;
        if let Some(last) = runs.last_mut() { last.flags |= FIEMAP_EXTENT_LAST; }
        let end = start.saturating_add(len);
        for run in runs {
            if run.logical < end && start < run.logical + run.length && !emit(run) { break; }
        }
        Ok(())
    }

    pub(crate) fn seek(&self, offset: u64, which: HoleOrData) -> KResult<u64> {
        // SAFETY: the sleeping read side keeps extent republishing out of the query.
        let _mapping = unsafe { self.invalidate_lock.read() };
        let size = self.size.load(Ordering::Acquire);
        if size <= offset { return Err(VfsError::Enxio); }
        let mut seek = SeekCursor::new(offset, size, which);
        for run in self.mappings()? {
            let start = run.logical;
            let end = size.min(start + run.length);
            if start >= end { break; }
            if end <= offset { continue; }
            if run.flags & FIEMAP_EXTENT_UNWRITTEN == 0 {
                if let Some(hit) = seek.visit(start,end) { return Ok(hit); }
            } else {
                let pages = self.pages.lock();
                for (&idx, _) in pages.range(start.max(offset) / PG as u64..end.div_ceil(PG as u64)) {
                    let page = idx * PG as u64;
                    if let Some(hit) = seek.visit(page.max(start), (page + PG as u64).min(end)) { return Ok(hit); }
                }
            }
        }
        seek.finish()
    }
}


pub(crate) struct SeekCursor { cursor: u64, size: u64, data: bool }

impl SeekCursor {
    pub(crate) fn new(offset: u64, size: u64, which: HoleOrData) -> Self {
        Self { cursor: offset, size, data: matches!(which, HoleOrData::Data) }
    }

    pub(crate) fn visit(&mut self, start: u64, end: u64) -> Option<u64> {
        let end = self.size.min(end);
        if end <= self.cursor || start >= end { return None; }
        if self.data { return Some(start.max(self.cursor)); }
        if start > self.cursor { return Some(self.cursor); }
        self.cursor = end;
        None
    }

    pub(crate) fn finish(self) -> KResult<u64> {
        if self.data { Err(VfsError::Enxio) } else { Ok(self.cursor) }
    }
}
