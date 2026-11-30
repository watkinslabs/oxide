//! Preparation owns acquired qblocks until the entire path can publish.
use alloc::{collections::BTreeMap, vec, vec::Vec};
use crate::{Inode, Mount, MountError};
use crate::mount::{ErrorDisposition, ErrorPhase};
use super::super::backend::{self, Qinfo, MAX_QTREE_DEPTH, QBLK_BITS, QBLK_SIZE,
    QT_DQDBHEADER, QT_TREEOFF, entries_per_blk, entry_unused, le16, le32, put16, put32, qindex};
use super::super::blocks::{prepare_qblk_write, publish_qblk_writes};

struct InsertPrefix<'a> {
    mount: &'a Mount,
    ino: u32,
    inode: &'a Inode,
    qi: &'a mut Qinfo,
    // After-images only: existing tree/free-entry bytes are not published yet.
    writes: BTreeMap<u32, Vec<u8>>,
    acquired: Vec<u32>,
    published_free_entry: u32,
    growth_attempted: bool,
}

/// Prepare and publish one complete record path. # C: O(depth + touched free-entry neighbors)
pub(in crate::quota) fn insert_dquot(mount: &Mount, ino: u32, inode: &Inode, qi: &mut Qinfo,
    qid: vfs::Kqid) -> vfs::KResult<u64> {
    if qi.blocks <= QT_TREEOFF || qi.depth >= MAX_QTREE_DEPTH || qi.depth == 0 {
        return Err(vfs::VfsError::Eio);
    }
    let published_free_entry = qi.free_entry;
    let mut owner = InsertPrefix { mount, ino, inode, qi, writes: BTreeMap::new(),
        acquired: Vec::new(), published_free_entry, growth_attempted: false };
    let result = (|| {
        let offset = owner.path(QT_TREEOFF, qid.id, 0, &mut Vec::new())?;
        let grown = backend::read_quota_inode(mount, ino)?;
        publish_qblk_writes(mount, &grown, &owner.writes)?;
        Ok(offset)
    })();
    match result {
        Ok(offset) => Ok(offset),
        Err(original) => {
            if let Err(cleanup) = owner.cancel(qid.kind) {
                mount.filesystem_error(MountError::Quota(cleanup), ErrorPhase::Cleanup, ErrorDisposition::Abort);
                return Err(cleanup);
            }
            Err(original)
        }
    }
}

impl InsertPrefix<'_> {
    fn read(&self, block: u32) -> vfs::KResult<Vec<u8>> {
        if let Some(bytes) = self.writes.get(&block) { return Ok(bytes.clone()); }
        backend::read_qblk(self.mount, self.inode, block)
    }

    fn stage(&mut self, block: u32, bytes: Vec<u8>) -> vfs::KResult<()> {
        prepare_qblk_write(self.mount)?;
        self.writes.insert(block, bytes);
        Ok(())
    }

    fn allocate(&mut self, ancestors: &[u32]) -> vfs::KResult<u32> {
        let block;
        if self.qi.free_blk != 0 {
            block = self.qi.free_blk;
            let bytes = self.read(block)?;
            self.check_header(&bytes)?;
            if block <= QT_TREEOFF || block >= self.qi.blocks || self.acquired.contains(&block)
                || ancestors.contains(&block) || le32(&bytes, 0) == block {
                return Err(vfs::VfsError::Eio);
            }
            self.qi.free_blk = le32(&bytes, 0);
        } else {
            block = self.qi.blocks;
            let next = block.checked_add(1).ok_or(vfs::VfsError::Efbig)?;
            self.growth_attempted = true;
            backend::write_qblk(self.mount, self.ino, self.inode, block, &vec![0; QBLK_SIZE])?;
            self.qi.blocks = next;
        }
        self.acquired.push(block);
        self.writes.insert(block, vec![0; QBLK_SIZE]);
        Ok(block)
    }

    fn path(&mut self, block: u32, id: u32, depth: usize, ancestors: &mut Vec<u32>) -> vfs::KResult<u64> {
        if ancestors.contains(&block) { return Err(vfs::VfsError::Eio); }
        ancestors.push(block);
        let mut bytes = self.read(block)?;
        let index = qindex(id, depth);
        let next = le32(&bytes, index * 4);
        if next >= self.qi.blocks || (next != 0 && ancestors.contains(&next)) {
            return Err(vfs::VfsError::Eio);
        }
        let (child, offset) = if depth + 1 == self.qi.depth {
            let offset = self.reserve_entry((next != 0).then_some(next), id, ancestors)?;
            ((offset >> QBLK_BITS) as u32, offset)
        } else {
            let child = if next == 0 { self.allocate(ancestors)? } else { next };
            (child, self.path(child, id, depth + 1, ancestors)?)
        };
        ancestors.pop();
        if next == 0 {
            put32(&mut bytes, index * 4, child);
            self.stage(block, bytes)?;
        }
        Ok(offset)
    }

    fn check_header(&self, bytes: &[u8]) -> vfs::KResult<()> {
        if le32(bytes, 0) >= self.qi.blocks || le32(bytes, 4) >= self.qi.blocks
            || usize::from(le16(bytes, 8)) > entries_per_blk(self.qi) {
            return Err(vfs::VfsError::Eio);
        }
        Ok(())
    }

    fn reserve_entry(&mut self, existing: Option<u32>, id: u32, ancestors: &[u32]) -> vfs::KResult<u64> {
        let block = match existing {
            Some(block) => block,
            None if self.qi.free_entry != 0 => self.qi.free_entry,
            None => { let block = self.allocate(ancestors)?; self.qi.free_entry = block; block },
        };
        if block <= QT_TREEOFF || block >= self.qi.blocks || ancestors.contains(&block) { return Err(vfs::VfsError::Eio); }
        let mut bytes = self.read(block)?;
        self.check_header(&bytes)?;
        let mut used = 0;
        let mut slot = None;
        for index in 0..entries_per_blk(self.qi) {
            let off = QT_DQDBHEADER + index * self.qi.entry_size;
            let entry = &bytes[off..off + self.qi.entry_size];
            if entry_unused(entry) { if slot.is_none() { slot = Some(off); } }
            else {
                if le32(entry, 0) == id { return Err(vfs::VfsError::Eio); }
                used += 1;
            }
        }
        let slot = slot.ok_or(vfs::VfsError::Enospc)?;
        // Header counts include the currently reserved empty slot until the
        // caller writes its record, as required by the existing offset handoff.
        put16(&mut bytes, 8, (used + 1) as u16);
        if used + 1 >= entries_per_blk(self.qi) {
            self.remove_free_entry(block, &mut bytes)?;
        }
        self.stage(block, bytes)?;
        Ok((u64::from(block) << QBLK_BITS) + slot as u64)
    }

    fn remove_free_entry(&mut self, block: u32, bytes: &mut [u8]) -> vfs::KResult<()> {
        let next = le32(bytes, 0);
        let previous = le32(bytes, 4);
        if next == block || previous == block { return Err(vfs::VfsError::Eio); }
        if next != 0 {
            let mut neighbor = self.read(next)?;
            self.check_header(&neighbor)?;
            if le32(&neighbor, 4) != block { return Err(vfs::VfsError::Eio); }
            put32(&mut neighbor, 4, previous);
            self.stage(next, neighbor)?;
        }
        if previous != 0 {
            let mut neighbor = self.read(previous)?;
            self.check_header(&neighbor)?;
            if le32(&neighbor, 0) != block { return Err(vfs::VfsError::Eio); }
            put32(&mut neighbor, 0, next);
            self.stage(previous, neighbor)?;
        } else if self.qi.free_entry == block { self.qi.free_entry = next; }
        put32(bytes, 0, 0);
        put32(bytes, 4, 0);
        Ok(())
    }

    fn cancel(&mut self, kind: vfs::QuotaType) -> vfs::KResult<()> {
        self.writes.clear();
        // This field only changed in the unpublished plan, not in metadata.
        self.qi.free_entry = self.published_free_entry;
        if self.acquired.is_empty() && !self.growth_attempted { return Ok(()); }
        let grown = backend::read_quota_inode(self.mount, self.ino)?;
        // A failing growth may still have completed quota-file capacity. Own
        // every such logical qblock rather than losing a tail outside qinfo.
        let capacity = u32::try_from(grown.size.div_ceil(QBLK_SIZE as u64)).map_err(|_| vfs::VfsError::Efbig)?;
        for block in self.qi.blocks..capacity { self.acquired.push(block); }
        self.qi.blocks = self.qi.blocks.max(capacity);
        for &block in self.acquired.iter().rev() {
            let mut bytes = vec![0; QBLK_SIZE];
            put32(&mut bytes, 0, self.qi.free_blk);
            backend::write_qblk(self.mount, self.ino, &grown, block, &bytes)?;
            self.qi.free_blk = block;
        }
        if !self.acquired.is_empty() {
            let info = self.mount.vfs_superblock().map(|sb| sb.s_dquot.info(kind)).unwrap_or_default();
            backend::write_qinfo(self.mount, self.ino, &grown, self.qi, info)?;
        }
        Ok(())
    }
}
