//! Journald-shaped MAP_SHARED durability on an existing ext4 file.
extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::{Dentry, File, OpenFlags, SuperBlock};

const PAGE: u64 = 4096;

fn mount(disk: Arc<dyn BlockDevice>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>) {
    let fs = ext4::rootfs::Ext4Mount::open(disk).expect("open ext4 image");
    let filesystem: Arc<dyn FileSystem> = fs.clone();
    let root = filesystem.root();
    let sb = common::realize_sb(filesystem, root, 0xE471_0005, String::from("ext4"));
    (fs, sb)
}

fn open_rw(inode: &vfs::InodeRef) -> vfs::FileRef {
    File::new(inode.clone(), Dentry::new_root(inode.clone()), OpenFlags::O_RDWR)
}

fn mapped_store(inode: &vfs::InodeRef, offset: u64, bytes: &[u8]) {
    let mapping = inode.i_mapping().expect("regular-file mapping");
    let frame = mapping.shared_frame(offset).expect("shared-frame lookup").expect("shared frame");
    inode.mmap_page_mkwrite(offset).expect("shared write-fault admission");
    let base = pmm::setup::frame_ptr(frame.pa).expect("mapped frame pointer");
    // SAFETY: the admitted shared frame is pinned by the inode mapping and the
    // write remains within the selected page.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), base.add((offset % PAGE) as usize), bytes.len()); }
}

fn read_exact(inode: &vfs::InodeRef, offset: u64, expected: &[u8]) {
    let mut found = alloc::vec![0; expected.len()];
    assert_eq!(inode.read(offset, &mut found).expect("read persisted bytes"), found.len());
    assert_eq!(found, expected);
}

#[test]
fn existing_mapped_journal_survives_fdatasync_msync_and_remount() {
    common::boot_hosted_pmm();
    let disk = common::project_quota::named_disk();

    {
        let (fs, _sb) = mount(disk.clone());
        let inode = fs.state().create_at(b"/system.journal", 0o640).expect("create journal file");
        inode.truncate(2 * PAGE).expect("size journal file");
        open_rw(&inode).vfs_fsync(false).expect("persist initial journal file");
    }

    let fdatasync_record = b"FDATASYNC-MAPPED-JOURNAL-RECORD";
    {
        let (fs, _sb) = mount(disk.clone());
        let ino = fs.state().lookup_path(b"/system.journal").expect("pre-existing journal");
        let inode = fs.state().wrap_file(ino).expect("wrap journal inode");
        mapped_store(&inode, 127, fdatasync_record);
        open_rw(&inode).vfs_fsync(true).expect("fdatasync mapped journal");
    }

    let msync_record = b"MSYNC-MAPPED-JOURNAL-RECORD";
    {
        let (fs, _sb) = mount(disk.clone());
        let ino = fs.state().lookup_path(b"/system.journal").expect("journal after fdatasync");
        let inode = fs.state().wrap_file(ino).expect("wrap journal after fdatasync");
        read_exact(&inode, 127, fdatasync_record);
        mapped_store(&inode, PAGE + 211, msync_record);
        inode.mapping_fsync_range(PAGE, 2 * PAGE - 1).expect("msync mapped journal range");
    }

    let (fs, sb) = mount(disk.clone());
    let ino = fs.state().lookup_path(b"/system.journal").expect("journal after final remount");
    let inode = fs.state().wrap_file(ino).expect("wrap final journal");
    read_exact(&inode, 127, fdatasync_record);
    read_exact(&inode, PAGE + 211, msync_record);
    sb.sync_fs(true).expect("checkpoint journal image");
    common::project_quota::check_image(&common::project_quota::snapshot(&disk), "journald-mmap");
}
