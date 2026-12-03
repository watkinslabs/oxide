//! dma-buf file decisions: end discovery by seek, sync-ioctl flag ladders,
//! fence import usage, poll readiness and release at file release.

use std::any::Any;
use std::sync::{atomic::{AtomicBool, Ordering}, Arc};

use dma_buf::buffer::{self, DmaBufExporter};
use dma_buf::uapi::{DMA_BUF_SYNC_END, DMA_BUF_SYNC_READ, DMA_BUF_SYNC_RW, DMA_BUF_SYNC_WRITE};
use dma_buf::{DmaFence, Resv, ResvUsage};
use syscall::errno::Errno;

static RELEASED: AtomicBool = AtomicBool::new(false);
struct Exp;
impl DmaBufExporter for Exp { fn as_any(&self) -> &dyn Any { self } }
impl Drop for Exp { fn drop(&mut self) { RELEASED.store(true, Ordering::SeqCst); } }

fn fence(ctx: u64) -> Arc<DmaFence> { DmaFence::new(ctx, 1, "test", "line") }

#[test]
fn seek_only_discovers_the_end() {
    assert_eq!(buffer::seek(8192, vfs::SeekFrom::End, 0), Ok(8192));
    assert_eq!(buffer::seek(8192, vfs::SeekFrom::Start, 0), Ok(0));
    assert_eq!(buffer::seek(8192, vfs::SeekFrom::Current, 0), Err(Errno::Einval));
    assert_eq!(buffer::seek(8192, vfs::SeekFrom::End, -1), Err(Errno::Einval));
}

#[test]
fn sync_flag_ladders() {
    assert!(buffer::rw_flags_ok(DMA_BUF_SYNC_READ as u64));
    assert!(buffer::rw_flags_ok(DMA_BUF_SYNC_RW as u64));
    assert!(!buffer::rw_flags_ok(0), "neither read nor write");
    assert!(!buffer::rw_flags_ok(DMA_BUF_SYNC_END as u64 | 1), "END is not a sync-file flag");
}

#[test]
fn file_carries_reservation_readiness_and_releases_its_exporter() {
    let resv = Resv::new();
    let file = buffer::export(Arc::new(Exp), 4096, Arc::clone(&resv));
    let buf = buffer::dma_buf_of(&file).unwrap();
    assert_eq!(buf.size(), 4096);
    assert_eq!(buffer::sync(buf, 0), Err(Errno::Einval));
    assert_eq!(buffer::sync(buf, 0x10 | DMA_BUF_SYNC_READ as u64), Err(Errno::Einval));
    // A reader joins: writers may not start, readers may.
    let r = fence(3);
    assert_eq!(buffer::import_fence(buf, DMA_BUF_SYNC_READ, &r), Ok(()));
    assert_eq!(buffer::poll_mask(&resv), vfs::POLL_IN);
    // A writer joins: nobody may start.
    let w = fence(4);
    assert_eq!(buffer::import_fence(buf, DMA_BUF_SYNC_WRITE, &w), Ok(()));
    assert_eq!(buffer::poll_mask(&resv), 0);
    assert_eq!(resv.fences(ResvUsage::Write).len(), 1);
    assert_eq!(buffer::import_fence(buf, 0, &w), Err(Errno::Einval));
    w.signal();
    r.signal();
    assert_eq!(buffer::poll_mask(&resv), vfs::POLL_IN | vfs::POLL_OUT);
    assert_eq!(buffer::sync(buf, DMA_BUF_SYNC_RW as u64), Ok(()));
    assert_eq!(buffer::sync(buf, (DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END) as u64), Ok(()));
    assert!(!RELEASED.load(Ordering::SeqCst));
    vfs::file::fput_close_sync(file);
    assert!(RELEASED.load(Ordering::SeqCst), "the file's release drops the exporter");
}
