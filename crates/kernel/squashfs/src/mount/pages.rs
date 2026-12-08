//! A regular file's page cache: the one owner of its decompressed bytes.
//!
//! Every reader of a file's data — `read`, a page fault, readahead — comes
//! through here. A miss decompresses the whole block the page lies in and
//! files EVERY page of that block, because the codec ran over all of them and
//! discarding the rest would make the next fault in the same block pay the
//! codec again. A page the cache already holds is not refiled.
//!
//! A hit decodes nothing; a miss decodes its block without any filesystem-wide
//! lock, so misses on different CPUs decode in parallel.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::Cell;

use block::{BlockError, CachedPage, InodeId, PAGE_BYTES};
use syscall::errno::Errno;
use vfs::mapping::AddressSpaceOps;
use vfs::{KResult, SharedFrame};

use crate::volume::{Inode, Kind};

use super::{errno_to_vfs, SquashFs};

/// # C: O(1)
fn key(node: &Inode) -> InodeId { InodeId(u64::from(node.ino)) }

/// # C: O(1)
fn page_off(index: u64) -> u64 { index * PAGE_BYTES as u64 }

/// The pages of block `block_index` a decompressed window yields, each padded
/// to a whole page: the bytes past the end of a file read as zero.
/// # C: O(window bytes)
pub(crate) fn split_pages(window: &[u8]) -> Vec<Vec<u8>> {
    window.chunks(PAGE_BYTES).map(|c| {
        let mut page = alloc::vec![0u8; PAGE_BYTES];
        page[..c.len()].copy_from_slice(c);
        page
    }).collect()
}

impl SquashFs {
    /// Page `index` of `node`, decompressing its block on a miss.
    /// # Ctx: process # Sleeps: y # C: O(height) hit; O(block bytes) miss
    pub(crate) fn file_page(&self, node: &Inode, index: u64) -> Result<Arc<CachedPage>, Errno> {
        let k = key(node);
        if let Some(page) = self.pages.lookup(k, page_off(index)) { return Ok(page); }
        let failed: Cell<Option<Errno>> = Cell::new(None);
        let got = self.pages.read_page_with(k, page_off(index), || {
            self.fill_block(node, index).map_err(|e| { failed.set(Some(e)); BlockError::Eio })
        });
        got.map_err(|_| failed.get().unwrap_or(Errno::Eio))
    }

    /// Decompress the block page `index` lies in, file its other pages, and
    /// return page `index`'s bytes for the caller to publish.
    /// # Ctx: process # Sleeps: y # C: O(block bytes)
    fn fill_block(&self, node: &Inode, index: u64) -> Result<Vec<u8>, Errno> {
        let per_block = u64::from(self.block_size) / PAGE_BYTES as u64;
        let block = index / per_block;
        let first = block * per_block;
        let (chunk, base, end) = self.volume().block_window(node, block)?;
        let mut mine = None;
        for (i, page) in split_pages(&chunk[base..end]).into_iter().enumerate() {
            let at = first + i as u64;
            if at == index { mine = Some(page); continue; }
            // Already held, or being filled by another reader: both are the
            // same bytes, so the offer is simply not taken.
            self.pages.insert_new(key(node), page_off(at), page, 0, usize::MAX);
        }
        mine.ok_or(Errno::Eio)
    }

    /// Read a regular file through its page cache. # C: O(bytes + blocks missed)
    pub(crate) fn read_cached(&self, node: &Inode, off: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        if !matches!(node.kind, Kind::Reg { .. }) { return Err(Errno::Eisdir); }
        if off >= node.size { return Ok(0); }
        let want = core::cmp::min(buf.len() as u64, node.size - off) as usize;
        let mut done = 0usize;
        while done < want {
            let at = off + done as u64;
            let within = (at % PAGE_BYTES as u64) as usize;
            let page = self.file_page(node, at / PAGE_BYTES as u64)?;
            let take = core::cmp::min(want - done, PAGE_BYTES - within);
            buf[done..done + take].copy_from_slice(&page.data.lock()[within..within + take]);
            done += take;
        }
        Ok(done)
    }
}

/// A regular file's address space, as the memory manager reaches it.
///
/// Held state: none of its own. The pages live in the mount's cache keyed by
/// inode number, so every inode object built for one file — a lookup builds
/// one per walk — reaches the same pages.
pub(crate) struct SquashMapping {
    pub(crate) fs: Arc<SquashFs>,
    pub(crate) node: Inode,
}

impl AddressSpaceOps for SquashMapping {
    /// The cache page itself as a machine frame: a shared mapping of an
    /// immutable file is the file's page, not a copy of it.
    /// # Ctx: process # Sleeps: y # C: O(block bytes) on a miss
    fn shared_frame(&self, off: u64) -> KResult<Option<SharedFrame>> {
        if off >= self.node.size { return Ok(None); }
        self.fs.file_page(&self.node, off / PAGE_BYTES as u64).map_err(errno_to_vfs)?;
        let pa = self.fs.pages.ensure_frame(key(&self.node), off - off % PAGE_BYTES as u64);
        Ok(pa.map(|pa| SharedFrame { pa, map_ref_held: false }))
    }

    /// The fault's fill. # C: O(bytes)
    fn read_at(&self, off: u64, dst: &mut [u8]) -> KResult<usize> {
        self.fs.read_cached(&self.node, off, dst).map_err(errno_to_vfs)
    }

    /// Bring a window in, a block at a time. Best-effort: a failure stops it.
    /// # C: O(blocks in window)
    fn readahead(&self, start: u64, nr_pages: u64) {
        let per_block = u64::from(self.fs.block_size) / PAGE_BYTES as u64;
        let last = self.node.size.div_ceil(PAGE_BYTES as u64);
        let mut index = start;
        while index < start.saturating_add(nr_pages) && index < last {
            if self.fs.file_page(&self.node, index).is_err() { return; }
            index = (index / per_block + 1) * per_block;
        }
    }

    /// Held, without fetching. # C: O(height)
    fn mincore_page(&self, off: u64) -> bool { self.fs.pages.holds(key(&self.node), off / PAGE_BYTES as u64) }

    /// The image never changes, so the length is the inode's. # C: O(1)
    fn size(&self) -> u64 { self.node.size }
}
