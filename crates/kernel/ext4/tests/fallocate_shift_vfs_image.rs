//! `fallocate(2)` COLLAPSE_RANGE / INSERT_RANGE driven through the ext4 inode
//! operation, not the extent primitive underneath it: the mode dispatch has to
//! reach the shift, the ext4-side argument rules have to run before it, and the
//! inode's cached size has to end up where the on-disk size did.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::uapi::{FALLOC_FL_COLLAPSE_RANGE, FALLOC_FL_INSERT_RANGE};

const IMAGE: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;
const FILE_BLOCKS: u32 = 8;
const RANGE_START_BLOCKS: u64 = 2;
const RANGE_LEN_BLOCKS: u64 = 2;
const MISALIGN_BYTES: u64 = 1;

fn build_disk() -> Arc<dyn BlockDevice> {
    let cap = (IMAGE.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: IMAGE.to_vec(), ..Default::default() };
    disk.submit_sync(&mut req).unwrap();
    disk
}

/// A mounted image plus a wrapped inode over a file whose block `i` holds the
/// byte `i`, so the post-shift layout reads straight off the block contents.
fn fixture(name: &[u8]) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<vfs::SuperBlock>, vfs::InodeHold, u32, u64) {
    common::boot_hosted_pmm();
    let m = ext4::rootfs::Ext4Mount::open(build_disk()).unwrap();
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb(fs.clone(), root, 0x5348_4654, String::from("ext4"));
    let bs = m.state().mount.sb.block_size as u64;
    let ino = m.state().mount.create_file(2, name, 0o644, 0, 0).unwrap();
    for i in 0..FILE_BLOCKS {
        m.state().mount.write_at(ino, i as u64 * bs, &alloc::vec![i as u8; bs as usize]).unwrap();
    }
    let inode = m.state().wrap_file(ino).expect("wrap");
    (m, sb, inode, ino, bs)
}

fn block_tags(m: &ext4::rootfs::Ext4Mount, ino: u32, count: u32) -> std::vec::Vec<u8> {
    let disk_inode = m.state().mount.read_inode(ino).unwrap();
    (0..count).map(|lb| m.state().mount.read_file_block(&disk_inode, lb).unwrap()[0]).collect()
}

#[test]
fn the_collapse_mode_reaches_the_shift() {
    let (m, _sb, inode, ino, bs) = fixture(b"vfs_collapse.bin");
    inode.fallocate(FALLOC_FL_COLLAPSE_RANGE, RANGE_START_BLOCKS * bs, RANGE_LEN_BLOCKS * bs)
        .expect("collapse is served, not refused");
    let want = (FILE_BLOCKS as u64 - RANGE_LEN_BLOCKS) * bs;
    assert_eq!(m.state().mount.read_inode(ino).unwrap().size, want);
    assert_eq!(inode.size(), want, "the cached size follows the on-disk one");
    assert_eq!(block_tags(&m, ino, FILE_BLOCKS - RANGE_LEN_BLOCKS as u32), std::vec![0, 1, 4, 5, 6, 7]);
}

#[test]
fn the_insert_mode_reaches_the_shift() {
    let (m, _sb, inode, ino, bs) = fixture(b"vfs_insert.bin");
    inode.fallocate(FALLOC_FL_INSERT_RANGE, RANGE_START_BLOCKS * bs, RANGE_LEN_BLOCKS * bs)
        .expect("insert is served, not refused");
    let want = (FILE_BLOCKS as u64 + RANGE_LEN_BLOCKS) * bs;
    assert_eq!(m.state().mount.read_inode(ino).unwrap().size, want);
    assert_eq!(inode.size(), want);
    assert_eq!(block_tags(&m, ino, FILE_BLOCKS + RANGE_LEN_BLOCKS as u32),
        std::vec![0, 1, 0, 0, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn a_misaligned_shift_is_rejected_before_anything_moves() {
    let (m, _sb, inode, ino, bs) = fixture(b"vfs_misaligned.bin");
    let before = m.state().mount.read_inode(ino).unwrap().size;
    assert_eq!(inode.fallocate(FALLOC_FL_COLLAPSE_RANGE, MISALIGN_BYTES, bs),
        Err(vfs::VfsError::Einval));
    assert_eq!(inode.fallocate(FALLOC_FL_INSERT_RANGE, bs, bs + MISALIGN_BYTES),
        Err(vfs::VfsError::Einval));
    assert_eq!(m.state().mount.read_inode(ino).unwrap().size, before, "the file is untouched");
    assert_eq!(block_tags(&m, ino, FILE_BLOCKS), std::vec![0, 1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn a_collapse_reaching_eof_is_rejected_rather_than_treated_as_a_truncate() {
    let (m, _sb, inode, ino, bs) = fixture(b"vfs_eof.bin");
    let tail = FILE_BLOCKS as u64 - 1;
    assert_eq!(inode.fallocate(FALLOC_FL_COLLAPSE_RANGE, tail * bs, bs), Err(vfs::VfsError::Einval));
    assert_eq!(m.state().mount.read_inode(ino).unwrap().size, FILE_BLOCKS as u64 * bs);
}

#[test]
fn an_insert_at_or_past_eof_is_rejected() {
    let (m, _sb, inode, ino, bs) = fixture(b"vfs_insert_eof.bin");
    let eof = FILE_BLOCKS as u64 * bs;
    assert_eq!(inode.fallocate(FALLOC_FL_INSERT_RANGE, eof, bs), Err(vfs::VfsError::Einval));
    assert_eq!(m.state().mount.read_inode(ino).unwrap().size, eof);
}

#[cfg(target_arch = "x86_64")]
type Walker = hal_x86_64::vmm::PtWalkerX86;
#[cfg(target_arch = "aarch64")]
type Walker = hal_aarch64::vmm::PtWalkerArm;

struct Backing(vfs::InodeRef);
impl vmm::FileBacking for Backing {
    fn size_hint(&self) -> u64 { self.0.size() }
    fn file_rmap(&self) -> Option<Arc<vmm::FileRmap>> { Some(self.0.file_rmap()) }
    fn read_at(&self, off: u64, bytes: &mut [u8]) -> Result<usize, vmm::FileBackingError> {
        self.0.read(off, bytes).map_err(|_| vmm::FileBackingError::Io)
    }
}

fn table() -> Option<u64> {
    let frame = pmm::setup::alloc_object_frame()?;
    // SAFETY: this newly allocated hosted page table has one exclusive owner.
    unsafe { pmm::setup::frame_ptr(frame)?.write_bytes(0, hal::PAGE_SIZE_BYTES as usize); }
    Some(frame)
}

/// Hosted machine half: real file-rmap traversal and real leaf removal.
fn unmap_file(owner: &vmm::FileRmap, first: u64, end: u64) -> usize {
    let mut count = 0;
    let _ = owner.walk_range(first, end, |mm, mut address, _, pages| {
        for _ in 0..pages {
            // SAFETY: the test owns each hosted MM and runs without concurrent PTE writers.
            let removed = unsafe { hal::pt_walker::unmap_4k_at_root::<Walker>(mm.root_pa(), address, pmm::setup::direct_map_base()) };
            if let Some(leaf) = removed {
                // SAFETY: each test leaf acquired one matching object reference at install.
                unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(leaf); }
                count += 1;
            }
            address += hal::PAGE_SIZE_BYTES;
        }
    });
    count
}

#[test]
fn shift_revokes_mapped_pages_and_failed_preparation_refaults_original_bytes() {
    use hal::pt_walker::PtWalker;
    for mode in [FALLOC_FL_COLLAPSE_RANGE, FALLOC_FL_INSERT_RANGE] {
        for fail in [false, true] {
            if fail && mode == FALLOC_FL_INSERT_RANGE { continue; }
            let (mount, _sb, inode, _, bs) = fixture(b"mapped-shift");
            let page = hal::PAGE_SIZE_BYTES;
            assert!(page + bs < inode.size());
            let frame = inode.i_mapping().unwrap().shared_frame(page).unwrap().unwrap().pa;
            let root = table().unwrap();
            let mm = vmm::AddressSpace::new(root).unwrap();
            let address = 0x800000;
            let backing = Arc::new(Backing(Arc::clone(&inode)));
            mm.mmap(hal::UserVirtAddr::new(address), page as usize, vmm::VmaProt::READ,
                vmm::VmaFlags::SHARED, vmm::VmaBacking::File { backing, off: page }, true).unwrap();
            let leaf = Walker::pack_4k_leaf(frame, hal::PageFlags::READ | hal::PageFlags::USER);
            // SAFETY: the hosted MM is exclusive and its file PTE owns this extra frame reference.
            unsafe {
                pmm::setup::inc_object_ref(frame);
                hal::pt_walker::map_at_level_with_root::<Walker, _>(root, address, 3, leaf,
                    pmm::setup::direct_map_base(), &mut table).unwrap();
            }
            vmm::set_truncate_unmap_hook(unmap_file);
            if fail { mount.state().mount.fail_next_free_block_for_tests(); }
            let result = inode.fallocate(mode, page, bs);
            if fail {
                assert_eq!(result, Err(vfs::VfsError::Eio));
                assert_eq!(mount.state().mount.free_block_failure_count_for_tests(), 1);
            } else { result.unwrap(); }
            // SAFETY: synchronous fallocate completed; the test still owns the same hosted page table.
            unsafe { assert!(!hal::pt_walker::read_leaf_4k_at_root::<Walker>(root, address,
                pmm::setup::direct_map_base()).is_some_and(Walker::is_valid)); }
            let mut tag = [0];
            inode.read(page, &mut tag).unwrap();
            let expected = if fail { page / bs } else if mode == FALLOC_FL_COLLAPSE_RANGE { page / bs + 1 } else { 0 };
            assert_eq!(tag[0], expected as u8);
        }
    }
}

#[test]
fn path_overwrite_keeps_other_dirty_bytes_in_the_canonical_frame() {
    let (mount, _sb, inode, ino, bs) = fixture(b"canonical-write");
    let before = inode.size();
    inode.write(bs, &[0xa5]).unwrap();
    assert_eq!(mount.state().write_file(b"/canonical-write", &[0xbc]), Some(()));
    assert_eq!(inode.size(), before);
    let mut tag = [0];
    inode.read(0, &mut tag).unwrap();
    assert_eq!(tag, [0xbc]);
    inode.read(bs, &mut tag).unwrap();
    assert_eq!(tag, [0xa5]);
    let raw = mount.state().mount.read_inode(ino).unwrap();
    assert_eq!(mount.state().mount.read_file_block(&raw, 0).unwrap()[0], 0xbc);
    assert_eq!(mount.state().mount.read_file_block(&raw, 1).unwrap()[0], 0xa5);
    assert_eq!(mount.state().write_file(b"/canonical-write", &alloc::vec![0; bs as usize + 1]), None);
}
