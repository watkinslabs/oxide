extern crate alloc;

use std::sync::Arc;
use vfs::fs::FileSystem;
use vmm::{AddressSpace, VmaBacking, VmaFlags, VmaProt};

#[path = "../../vfs/tests/common/mod.rs"]
mod mounts;
#[allow(dead_code, unused_imports)]
#[path = "../src/anon_dname.rs"]
mod anon_dname;
#[path = "../src/mmap_file.rs"]
mod mmap_file;

fn init_page_pool() {
    use boot_info::{BootFramebuffer, BootInfo, BootMemKind, BootMemRegion};
    const BYTES: usize = 16 * 1024 * 1024;
    let layout = std::alloc::Layout::from_size_align(BYTES, 4096).unwrap();
    // SAFETY: this dedicated test process retains its aligned direct-map arena until exit.
    let base = unsafe { std::alloc::alloc_zeroed(layout) };
    assert!(!base.is_null());
    let region = BootMemRegion { base_pa: 0, len: BYTES as u64, kind: BootMemKind::Usable };
    let info = BootInfo { memmap_count: 1, memmap_ptr: &region, seed: [0; 32],
        boot_ns: 0, rsdp_pa: 0, hhdm_offset: base as u64, framebuffer: BootFramebuffer::EMPTY,
        dtb_pa: 0, dtb_len: 0, dtb_crc32: 0, bsp_lapic_id: 0, _pad: 0 };
    // SAFETY: one initializer, the descriptor is live for the call and the pool outlives the mapping.
    unsafe { pmm::setup::init_from_boot_info(&info).unwrap(); }
}

#[test]
fn last_vma_keeps_the_open_file_and_detached_mount_alive() {
    init_page_pool();
    vfs::mount::set_current_ns_provider(mounts::current_namespace);
    mounts::install();
    mounts::set_current_namespace(mounts::namespace_for_key(1022));
    let ctx = vfs::CreateCtx::root();
    let root_fs = fs::tmpfs::TmpfsFs::new("root".into());
    root_fs.root().unwrap().mkdir("mapped", 0o755, &ctx).unwrap();
    mounts::register("/", root_fs).unwrap();
    let fs = fs::tmpfs::TmpfsFs::new("mapped".into());
    mounts::register("/mapped", fs.clone()).unwrap();
    let mount = mounts::mount_at_path_exact("/mapped").unwrap();
    let dir = fs.root().unwrap();
    let created = dir.create_child("payload", 0o600, &ctx).unwrap();
    let inode = created.inode().clone();
    let dentry = vfs::d_add(&mount.mnt_root().unwrap(), "payload", created);
    let file = vfs::file::open_file_at(inode.clone(), dentry.clone(), vfs::OpenFlags::O_RDWR,
        mount.mnt_id, vfs::FileCred::root(), None).unwrap();
    assert_eq!(inode.write(4096, b"still mapped").unwrap(), 12);
    let original = vfs::FileRef::downgrade(&file);
    let fds = vfs::FdTable::new();
    let fd = fds.alloc(file).unwrap();
    let mm = AddressSpace::new(0).unwrap();
    let backing = mmap_file::InodeFileBacking::new(fds.get(fd).unwrap(), b"/mapped/payload".to_vec());
    let start = mm.mmap(None, 8192, VmaProt::READ, VmaFlags::PRIVATE,
        VmaBacking::File { backing, off: 0 }, false).unwrap();
    dir.unlink_child("payload").unwrap();
    vfs::dcache::d_unlink(&dentry);
    fds.close(fd).unwrap();
    assert_eq!(mount.writers(), 1);
    assert_eq!(vfs::mount::unregister_top(&mounts::dentry("/mapped"), true), 1);
    assert_eq!(mount.sb().s_active(), 1);
    let second = hal::UserVirtAddr::new(start.as_u64() + 4096).unwrap();
    mm.munmap(start, 4096).unwrap();
    assert!(original.upgrade().is_some());
    assert_eq!(mount.mnt_count(), 1);
    {
        let vma = mm.find_vma(second).unwrap();
        let VmaBacking::File { backing, off } = &vma.backing else { panic!("missing file backing") };
        let mut bytes = [0; 12];
        assert_eq!(backing.read_at(*off, &mut bytes).unwrap(), bytes.len());
        assert_eq!(&bytes, b"still mapped");
    }
    mm.munmap(second, 4096).unwrap();
    assert!(original.upgrade().is_none());
    vfs::cleanup::drain_delayed_cleanup();
    assert_eq!(mount.writers(), 0);
    assert_eq!(mount.mnt_count(), 0);
    assert_eq!(mount.sb().s_active(), 0);
}


#[test]
fn anonymous_mapping_transfers_the_creator_reference_to_the_file() {
    let created = fs::tmpfs::tmpfs_anon_file();
    let inode = created.inode().clone();
    assert_eq!(inode.i_count(), 1);
    let file = mmap_file::anonymous_file(created, mmap_file::SHARED_ANON_NAME);
    assert_eq!(inode.i_count(), 2, "file and dentry each hold one reference");
    let backing = mmap_file::InodeFileBacking::new(file, Vec::new());
    assert_eq!(inode.i_count(), 2);
    drop(backing);
    vfs::cleanup::drain_delayed_cleanup();
    assert_eq!(inode.i_count(), 0);
}

/// Pseudo files render `/<name> (deleted)` in the map path every maps line and
/// core-dump file table reads: SysV segments by key, shared-anonymous memory
/// as `/dev/zero`.
#[test]
fn anonymous_backing_map_path_is_the_pseudo_dentry_name() {
    let sysv = mmap_file::anonymous_backing(fs::tmpfs::tmpfs_anon_file(), &ipc::sysv_shm::segment_file_name(0x2a));
    assert_eq!(vmm::FileBacking::map_path(&*sysv), Some(&b"/SYSV0000002a (deleted)"[..]));
    let zero = mmap_file::anonymous_backing(fs::tmpfs::tmpfs_anon_file(), mmap_file::SHARED_ANON_NAME);
    assert_eq!(vmm::FileBacking::map_path(&*zero), Some(&b"/dev/zero (deleted)"[..]));
    let huge = mmap_file::anonymous_backing(fs::tmpfs::tmpfs_anon_file(), mmap_file::ANON_HUGEPAGE_NAME);
    assert_eq!(vmm::FileBacking::map_path(&*huge), Some(&b"/anon_hugepage (deleted)"[..]));
    drop((sysv, zero, huge));
    vfs::cleanup::drain_delayed_cleanup();
}
