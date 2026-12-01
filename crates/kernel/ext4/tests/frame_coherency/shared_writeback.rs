use super::*;
use hal::{PageFlags, UserVirtAddr};
use hal::pt_walker::{self, PtWalker};

#[cfg(target_arch = "x86_64")]
type Walker = hal_x86_64::vmm::PtWalkerX86;
#[cfg(target_arch = "aarch64")]
type Walker = hal_aarch64::vmm::PtWalkerArm;

struct Backing(vfs::InodeRef);
impl vmm::FileBacking for Backing {
    fn size_hint(&self) -> u64 { PG as u64 }
    fn file_rmap(&self) -> Option<Arc<vmm::FileRmap>> { Some(self.0.file_rmap()) }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, vmm::FileBackingError> {
        self.0.read(off, buf).map_err(|_| vmm::FileBackingError::Io)
    }
}

fn table() -> Option<u64> {
    let pa = pmm::setup::alloc_object_frame()?;
    // SAFETY: fresh hosted PMM frame, held by this test's address space.
    unsafe { pmm::setup::frame_ptr(pa)?.write_bytes(0, PG); }
    Some(pa)
}

#[test]
fn repeated_mapped_stores_across_writeback_refault_and_survive_remount() {
    common::boot_hosted_pmm();
    let disk = fresh_disk();
    let (fs, _sb) = open_with_sb(disk.clone());
    let ino = fs.state().lookup_path(b"/hello.txt").unwrap();
    let inode = fs.state().wrap_file(ino).unwrap();
    let mapping = inode.i_mapping().unwrap();
    let frame = mapping.shared_frame(0).unwrap().unwrap().pa;
    let root = table().unwrap();
    let mm = vmm::AddressSpace::new(root).unwrap();
    let hhdm = pmm::setup::direct_map_base();
    let va = 0x800000;
    let private = va + PG as u64;
    let write_leaf = Walker::pack_4k_leaf(frame, PageFlags::READ | PageFlags::WRITE | PageFlags::USER);
    let backing = Arc::new(Backing(Arc::clone(&inode)));
    let rw = vmm::VmaProt::READ | vmm::VmaProt::WRITE;
    for (addr, flags) in [(va, vmm::VmaFlags::SHARED), (private, vmm::VmaFlags::PRIVATE)] {
        mm.mmap(UserVirtAddr::new(addr), PG, rw, flags,
            vmm::VmaBacking::File { backing: backing.clone(), off: 0 }, true).unwrap();
    }
    let private_leaf = Walker::pack_4k_leaf(table().unwrap(), PageFlags::READ | PageFlags::WRITE | PageFlags::USER);
    // SAFETY: hosted MM root and every subordinate table are exclusively owned here.
    unsafe { pt_walker::map_at_level_with_root::<Walker, _>(root, private, 3, private_leaf, hhdm, &mut table).unwrap(); }
    for marker in [0xa5, 0x67] {
        inode.mmap_page_mkwrite(0).unwrap();
        // SAFETY: model the userspace store only while its PTE grants write access.
        unsafe {
            pt_walker::map_at_level_with_root::<Walker, _>(root, va, 3, write_leaf, hhdm, &mut table).unwrap();
            *pmm::setup::frame_ptr(frame).unwrap() = marker;
        }
        mapping.writeback().unwrap();
        // SAFETY: reads of the hosted MM's retained page table after synchronous writeback.
        unsafe {
            assert_eq!(pt_walker::read_leaf_4k_at_root::<Walker>(root, va, hhdm), Some(Walker::leaf_wrprotect(write_leaf)));
            assert_eq!(pt_walker::read_leaf_4k_at_root::<Walker>(root, private, hhdm), Some(private_leaf));
        }
    }
    fs.state().mount.commit_batch().unwrap();
    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_file_block(&reopened.read_inode(ino).unwrap(), 0).unwrap()[0], 0x67);
}
