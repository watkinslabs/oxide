//! Real ext4 DAX data and mapping qualification on one hosted PMM aperture.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use core::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::thread_local;

use block::BlockDevice;
use common::dax::DaxDisk;
use ext4::rootfs::Ext4Mount;
use hal::{MmuOps, Pa, PageFlags, PageSize, UserVirtAddr, Va};
use vfs::fs::FileSystem;
use vfs::uapi::{FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE};
use vfs::{ActiveSuper, InodeRef};
use vmm::{AddressSpace, FaultAccess, FaultKind, FileBacking, FileBackingError,
    VmaBacking, VmaFlags, VmaProt};

const IMAGE_BYTES: u64 = 16 * 1024 * 1024;
const PAYLOAD: &[u8] = b"persistent dax bytes across direct mapping and reopen";
const MAP_VA: u64 = 0x40_0000;
const ROOT_PA: u64 = 0x1000;

#[cfg(target_arch = "x86_64")]
type Walker = hal_x86_64::vmm::PtWalkerX86;
#[cfg(target_arch = "aarch64")]
type Walker = hal_aarch64::vmm::PtWalkerArm;

thread_local! {
    static LEAVES: RefCell<HashMap<u64, (u64, u64)>> = RefCell::new(HashMap::new());
}

struct TestMmu;

impl MmuOps for TestMmu {
    unsafe fn map(va: Va, pa: Pa, flags: PageFlags, _size: PageSize) -> Option<Pa> {
        LEAVES.with(|leaves| leaves.borrow_mut().insert(va.0, (pa.0, flags.bits())))
            .filter(|(old, _)| (old >> 12) != (pa.0 >> 12))
            .map(|(old, _)| Pa(old))
    }

    unsafe fn unmap(va: Va, _size: PageSize) {
        LEAVES.with(|leaves| { leaves.borrow_mut().remove(&va.0); });
    }

    fn translate(va: Va) -> Option<(Pa, PageFlags)> {
        LEAVES.with(|leaves| leaves.borrow().get(&va.0).copied())
            .map(|(pa, flags)| (Pa(pa), PageFlags::from_bits_truncate(flags)))
    }

    unsafe fn flush_va(_va: Va) {}
    fn flush_all_local() {}

    unsafe fn map_at(_root_pa: u64, va: Va, pa: Pa, flags: PageFlags,
        _size: PageSize, _spare: &mut Option<u64>) -> Result<(), hal::pt_walker::WalkErr>
    {
        LEAVES.with(|leaves| {
            let mut leaves = leaves.borrow_mut();
            if leaves.get(&va.0).is_some_and(|(old, _)| *old != pa.0) {
                return Err(hal::pt_walker::WalkErr::AlreadyMapped);
            }
            leaves.insert(va.0, (pa.0, flags.bits()));
            Ok(())
        })
    }

    unsafe fn activate(_root_pa: u64) {}
}

struct DaxBacking(InodeRef);

impl FileBacking for DaxBacking {
    fn read_at(&self, off: u64, dst: &mut [u8]) -> Result<usize, FileBackingError> {
        self.0.read(off, dst).map_err(|_| FileBackingError::Io)
    }

    fn size_hint(&self) -> u64 { self.0.size() }
    fn ino(&self) -> u64 { self.0.ino() }
    fn file_rmap(&self) -> Option<Arc<vmm::FileRmap>> { Some(self.0.file_rmap()) }
    fn dax_frame(&self, off: u64) -> Option<u64> { self.0.mmap_dax_frame(off) }

    fn page_mkwrite(&self, off: u64) -> Result<(), FileBackingError> {
        self.0.mmap_page_mkwrite(off).map_err(|_| FileBackingError::Io)
    }
}

fn table() -> Option<u64> {
    let frame = pmm::setup::alloc_object_frame()?;
    // SAFETY: this newly allocated hosted page table has one exclusive owner.
    unsafe { pmm::setup::frame_ptr(frame)?.write_bytes(0, hal::PAGE_SIZE_BYTES as usize); }
    Some(frame)
}

fn map_real_leaf(inode: &InodeRef, pa: u64) -> (Arc<AddressSpace>, u64) {
    use hal::pt_walker::PtWalker;
    let root = table().unwrap();
    let address_space = AddressSpace::new(root).unwrap();
    let backing: Arc<dyn FileBacking> = Arc::new(DaxBacking(inode.clone()));
    address_space.mmap(Some(UserVirtAddr::new(MAP_VA).unwrap()),
        hal::PAGE_SIZE_BYTES as usize, VmaProt::READ | VmaProt::WRITE,
        VmaFlags::SHARED, VmaBacking::File { backing, off: 0 }, true).unwrap();
    let leaf = Walker::pack_4k_leaf(pa, PageFlags::READ | PageFlags::WRITE | PageFlags::USER);
    // SAFETY: the test owns this hosted root and installs the exact DAX PFN
    // without taking a PMM reference, matching the production fault contract.
    unsafe {
        hal::pt_walker::map_at_level_with_root::<Walker, _>(root, MAP_VA, 3, leaf,
            pmm::setup::direct_map_base(), &mut table).unwrap();
    }
    (address_space, root)
}

fn assert_leaf_absent(root: u64) {
    use hal::pt_walker::PtWalker;
    // SAFETY: the test retains the hosted root throughout this read.
    unsafe {
        assert!(!hal::pt_walker::read_leaf_4k_at_root::<Walker>(root, MAP_VA,
            pmm::setup::direct_map_base()).is_some_and(Walker::is_valid));
    }
}

fn unmap_dax(owner: &vmm::FileRmap, first: u64, end: u64) -> usize {
    let mut count = 0;
    let _ = owner.walk_range(first, end, |mapping, mut va, mut page, pages| {
        for _ in 0..pages {
            let address = UserVirtAddr::new(va).unwrap();
            mapping.tear_file_page_if(address, owner, page, |vma| {
                // SAFETY: the test owns the hosted page-table root and the
                // file-rmap walk holds the mapping stable through this tear.
                let removed = unsafe {
                    hal::pt_walker::unmap_4k_at_root::<Walker>(mapping.root_pa(), va,
                        pmm::setup::direct_map_base())
                };
                if let Some(pa) = removed {
                    assert!(vma.owns_device_frame(va, pa));
                    count += 1;
                }
                removed.is_some()
            });
            va += hal::PAGE_SIZE_BYTES;
            page += 1;
        }
    });
    count
}

struct Image(PathBuf);

impl Image {
    fn fresh() -> Self {
        let path = std::env::temp_dir().join(format!(
            "oxide-ext4-dax-{}.img", std::process::id()));
        let image = Self(path);
        std::fs::File::create(&image.0).unwrap().set_len(IMAGE_BYTES).unwrap();
        let output = Command::new("mke2fs").args([
            "-q", "-F", "-t", "ext4", "-b", "4096", "-N", "256",
            "-O", "^has_journal,^inline_data",
        ]).arg(&image.0).output().expect("mke2fs required for DAX qualification");
        assert!(output.status.success(), "mke2fs: {}",
            String::from_utf8_lossy(&output.stderr));
        image
    }

    fn check(&self) {
        let output = Command::new("e2fsck").args(["-f", "-n"]).arg(&self.0)
            .output().expect("e2fsck required for DAX qualification");
        assert!(output.status.success(), "e2fsck: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr));
    }
}

impl Drop for Image {
    fn drop(&mut self) { let _ = std::fs::remove_file(&self.0); }
}

fn open(disk: Arc<dyn BlockDevice>) -> (Arc<Ext4Mount>, ActiveSuper) {
    let mount = Ext4Mount::open_with_data(disk, None, "dax=always").unwrap();
    let fs: Arc<dyn FileSystem> = mount.clone();
    let root = fs.root();
    let sb = ActiveSuper::from_legacy_mount(||
        Ok(common::realize_sb(fs, root, 0xDA_0001, String::from("ext4-dax"))))
        .unwrap();
    (mount, sb)
}

fn qualify_shared_fault(inode: &InodeRef, dax_pa: u64) {
    LEAVES.with(|leaves| leaves.borrow_mut().clear());
    let backing: Arc<dyn FileBacking> = Arc::new(DaxBacking(inode.clone()));
    let address_space = AddressSpace::new(ROOT_PA).unwrap();
    let va = UserVirtAddr::new(MAP_VA).unwrap();
    address_space.mmap(Some(va), hal::PAGE_SIZE_BYTES as usize,
        VmaProt::READ | VmaProt::WRITE, VmaFlags::SHARED,
        VmaBacking::File { backing, off: 0 }, true).unwrap();

    // SAFETY: TestMmu owns the isolated hosted leaf table and DAX faults must
    // install the device-owned frame without consuming an allocator frame.
    unsafe {
        address_space.handle_page_fault::<TestMmu, _>(va,
            FaultKind::NotPresent { access: FaultAccess::Read },
            pmm::setup::direct_map_base(), || panic!("DAX read fault allocated a frame"))
            .unwrap();
    }
    let (read_pa, read_flags) = TestMmu::translate(Va(MAP_VA)).unwrap();
    assert_eq!(read_pa.0, dax_pa);
    assert!(!read_flags.contains(PageFlags::WRITE));

    // SAFETY: same isolated mapping; the protection fault must run ext4's
    // page_mkwrite admission and upgrade this same device PFN in place.
    unsafe {
        address_space.handle_page_fault::<TestMmu, _>(va,
            FaultKind::Protection { access: FaultAccess::Write },
            pmm::setup::direct_map_base(), || panic!("DAX write fault allocated a frame"))
            .unwrap();
    }
    let (write_pa, write_flags) = TestMmu::translate(Va(MAP_VA)).unwrap();
    assert_eq!(write_pa.0, dax_pa);
    assert!(write_flags.contains(PageFlags::WRITE));
    let vma = address_space.snapshot_vmas().pop().unwrap();
    assert!(vma.owns_device_frame(MAP_VA, dax_pa),
        "DAX teardown must classify the mapped PFN as device-owned");
    let retained = Cell::new(0usize);
    address_space.fork_cow_pages::<TestMmu, _>(0x2000,
        pmm::setup::direct_map_base(), |_| retained.set(retained.get() + 1)).unwrap();
    assert_eq!(retained.get(), 0, "fork must not acquire a PMM reference on a DAX PFN");
}

fn create_and_write(disk: Arc<DaxDisk>) -> u64 {
    let (mount, sb) = open(disk);
    let inode = mount.state().create_at(b"/dax-file", 0o600).unwrap();
    assert_ne!(inode.i_flags() & vfs::inode::S_DAX, 0);
    assert_eq!(inode.write(0, PAYLOAD).unwrap(), PAYLOAD.len());
    let pa = inode.mmap_dax_frame(0).expect("DAX physical frame");
    qualify_shared_fault(&inode, pa);
    let ptr = pmm::setup::frame_ptr(pa).expect("DAX HHDM frame");
    // SAFETY: mmap_dax_frame returned the file's page-aligned device aperture;
    // byte one lies inside the allocated first filesystem block.
    unsafe { *ptr.add(1) = b'X'; }
    let mut expected = PAYLOAD.to_vec();
    expected[1] = b'X';
    let mut got = alloc::vec![0u8; expected.len()];
    assert_eq!(inode.read(0, &mut got).unwrap(), expected.len());
    assert_eq!(got, expected);
    let ino = inode.ino();
    drop(inode);
    drop(sb);
    drop(mount);
    ino
}

fn verify_reopen(disk: Arc<DaxDisk>, ino: u64) {
    let (mount, sb) = open(disk);
    let inode = mount.state().wrap_file(ino as u32).unwrap();
    let mut expected = PAYLOAD.to_vec();
    expected[1] = b'X';
    let mut got = alloc::vec![0u8; expected.len()];
    assert_eq!(inode.read(0, &mut got).unwrap(), expected.len());
    assert_eq!(got, expected);
    drop(inode);
    drop(sb);
    drop(mount);
}

fn qualify_mapping_mutation(disk: Arc<DaxDisk>) {
    let (mount, sb) = open(disk);
    let inode = mount.state().create_at(b"/dax-mutation", 0o600).unwrap();
    let page = alloc::vec![0x5au8; hal::PAGE_SIZE_BYTES as usize];
    assert_eq!(inode.write(0, &page).unwrap(), page.len());
    let truncate_pa = inode.mmap_dax_frame(0).unwrap();
    let before = pmm::setup::frame_refcount(truncate_pa);
    let (_mapping, root) = map_real_leaf(&inode, truncate_pa);
    vmm::set_truncate_unmap_hook(unmap_dax);
    inode.truncate(0).unwrap();
    assert_leaf_absent(root);
    assert_eq!(pmm::setup::frame_refcount(truncate_pa), before,
        "truncate must revoke a DAX PTE without releasing its device PFN");

    assert_eq!(inode.write(0, &page).unwrap(), page.len());
    let punch_pa = inode.mmap_dax_frame(0).unwrap();
    let before = pmm::setup::frame_refcount(punch_pa);
    let (_mapping, root) = map_real_leaf(&inode, punch_pa);
    inode.fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
        0, hal::PAGE_SIZE_BYTES).unwrap();
    assert_leaf_absent(root);
    assert_eq!(pmm::setup::frame_refcount(punch_pa), before,
        "punch must revoke a DAX PTE without releasing its device PFN");
    assert!(inode.mmap_dax_frame(0).is_none());
    let mut zeroes = alloc::vec![1u8; hal::PAGE_SIZE_BYTES as usize];
    assert_eq!(inode.read(0, &mut zeroes).unwrap(), zeroes.len());
    assert!(zeroes.iter().all(|byte| *byte == 0));
    assert_eq!(inode.write(0, &page).unwrap(), page.len());
    let swap = ext4::rootfs::swapfile_backing(&inode).unwrap();
    assert_eq!(inode.mmap_page_mkwrite(0), Err(vfs::VfsError::Etxtbsy),
        "a shared writable fault must not mutate an active swapfile");
    drop(swap);
    drop(inode);
    drop(sb);
    drop(mount);
}

#[test]
fn dax_write_mapping_and_reopen_share_one_device_aperture() {
    common::boot_hosted_pmm();
    let image = Image::fresh();
    let formatted = std::fs::read(&image.0).unwrap();
    let disk = DaxDisk::from_image(&formatted);
    assert_eq!(disk.snapshot(), formatted, "DAX block aperture must own formatter bytes");
    let ino = create_and_write(disk.clone());
    verify_reopen(disk.clone(), ino);
    qualify_mapping_mutation(disk.clone());
    std::fs::write(&image.0, disk.snapshot()).unwrap();
    image.check();
}
