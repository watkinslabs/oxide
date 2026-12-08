//! A regular file's page cache: one decompression fills every page of its
//! block, every reader sees the same bytes, and the memory manager reaches the
//! file through its address space rather than a private copy.

use alloc::sync::Arc;
use alloc::vec::Vec;

use vfs::InodeRef;

use crate::mount::SquashFs;
use crate::test_image::Builder;

/// Two pages per block, so a block holds a page other than the one asked for.
const BS: u32 = 8192;
const PG: usize = 4096;

fn pattern(len: usize) -> Vec<u8> { (0..len).map(|i| (i * 7 + i / 4096) as u8).collect() }

fn mount(bytes: Vec<u8>) -> Arc<SquashFs> {
    const SECTOR: u32 = 512;
    let blocks = bytes.len().div_ceil(SECTOR as usize) as u64;
    let dev: Arc<dyn block::BlockDevice> = block::blockdev::MemDisk::<sync::TaskList>::new(SECTOR, blocks);
    let mut padded = bytes;
    padded.resize(blocks as usize * SECTOR as usize, 0);
    let mut req = block::BlockRequest::new_write(0, blocks as u32, padded);
    dev.submit_sync(&mut req).expect("stage the image");
    SquashFs::open(dev, "/dev/testdisk").expect("mount")
}

/// Three whole blocks and a short fourth: the tail page is partly past EOF.
fn fixture() -> (Arc<SquashFs>, Vec<u8>) {
    let data = pattern(3 * BS as usize + 5000);
    let fs = mount(Builder::new().block_size(BS).file("big", &data).hole_file("hole", 3 * BS as u64)
        .symlink("link", "big").build_bytes());
    (fs, data)
}

fn child(fs: &Arc<SquashFs>, name: &str) -> InodeRef {
    let root = fs.root_inode().unwrap();
    root.i_op().lookup(&root, name).unwrap().inode().clone()
}

#[test]
fn a_regular_file_has_an_address_space_and_nothing_else_does() {
    let (fs, _) = fixture();
    assert!(child(&fs, "big").i_mapping().is_some());
    assert!(child(&fs, "link").i_mapping().is_none());
    assert!(fs.root_inode().unwrap().i_mapping().is_none());
}

#[test]
fn one_miss_files_every_page_of_its_block_and_no_other() {
    let (fs, _) = fixture();
    let big = child(&fs, "big");
    let m = big.i_mapping().unwrap();
    let mut b = [0u8; 1];
    assert_eq!(m.read_at(PG as u64 + 10, &mut b).unwrap(), 1);
    // Page 1 was asked for; page 0 shares its block, pages 2 and 3 do not.
    assert!(m.mincore_page(0));
    assert!(m.mincore_page(PG as u64));
    assert!(!m.mincore_page(2 * PG as u64));
    assert!(!m.mincore_page(3 * PG as u64));
}

#[test]
fn the_fault_fill_and_read_return_the_files_bytes() {
    let (fs, data) = fixture();
    let big = child(&fs, "big");
    let m = big.i_mapping().unwrap();
    assert_eq!(m.size(), data.len() as u64);
    for off in (0..data.len()).step_by(PG) {
        let mut page = alloc::vec![0u8; PG];
        let n = m.read_at(off as u64, &mut page).unwrap();
        let end = (off + PG).min(data.len());
        assert_eq!(n, end - off);
        assert_eq!(&page[..n], &data[off..end], "page at {off}");
    }
    let mut all = alloc::vec![0u8; data.len() + 100];
    let n = big.i_fop().read(&big, 0, &mut all).unwrap();
    assert_eq!(&all[..n], &data[..]);
}

#[test]
fn a_read_straddling_blocks_is_assembled_from_cached_pages() {
    let (fs, data) = fixture();
    let big = child(&fs, "big");
    let off = BS as usize - 3;
    let mut buf = alloc::vec![0u8; PG + 6];
    assert_eq!(big.i_fop().read(&big, off as u64, &mut buf).unwrap(), buf.len());
    assert_eq!(&buf[..], &data[off..off + PG + 6]);
    // A second read of the same range is served from the same pages.
    let mut again = alloc::vec![0u8; PG + 6];
    big.i_fop().read(&big, off as u64, &mut again).unwrap();
    assert_eq!(again, buf);
}

#[test]
fn a_sparse_file_reads_as_zero_through_the_cache() {
    let (fs, _) = fixture();
    let hole = child(&fs, "hole");
    let mut buf = alloc::vec![0xffu8; 3 * BS as usize];
    assert_eq!(hole.i_mapping().unwrap().read_at(0, &mut buf).unwrap(), buf.len());
    assert!(buf.iter().all(|b| *b == 0));
}

#[test]
fn readahead_fills_the_window_without_copying_out() {
    let (fs, _) = fixture();
    let big = child(&fs, "big");
    let m = big.i_mapping().unwrap();
    m.readahead(0, 4);
    for i in 0..4u64 { assert!(m.mincore_page(i * PG as u64), "page {i}"); }
    assert!(!m.mincore_page(4 * PG as u64));
}

#[test]
fn every_inode_built_for_one_file_shares_its_pages() {
    let (fs, _) = fixture();
    let first = child(&fs, "big");
    let mut b = [0u8; 1];
    first.i_mapping().unwrap().read_at(0, &mut b).unwrap();
    let second = child(&fs, "big");
    assert!(second.i_mapping().unwrap().mincore_page(0));
}
