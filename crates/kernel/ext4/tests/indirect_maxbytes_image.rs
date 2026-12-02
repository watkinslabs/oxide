//! Legacy indirect-inode size admission on a checked-in miniature image.
extern crate alloc;
mod common;

use alloc::sync::Arc;
use vfs::fs::FileSystem;
use vfs::idmap::Idmap;
use vfs::{Dentry, File, Iattr, OpenFlags, VfsError, ATTR_SIZE};

#[test]
fn legacy_vfs_growth_stops_at_bitmap_maxbytes() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let m = &fs.state().mount;
    let ino = m.create_file(2, b"bitmap-maxbytes", 0o600, 0, 0).unwrap();
    let (mut raw, _) = m.read_inode_bytes(ino).unwrap();
    raw[0x20..0x24].fill(0);
    raw[0x28..0x28 + ext4::inode::I_BLOCK_LEN].fill(0);
    m.write_inode_bytes(ino, &raw).unwrap();

    let inode = fs.state().wrap_file(ino).unwrap();
    let file = File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)),
        OpenFlags::O_RDWR);
    let maxbytes = m.sb.bitmap_max_file_size();
    assert_eq!(file.pwrite(&[0x5a, 0xa5], (maxbytes - 1) as i64), Ok(1),
        "the final addressable byte is writable and a crossing write is clamped");
    assert_eq!(file.pwrite(&[0x5a], maxbytes as i64), Err(VfsError::Efbig));
    assert_eq!(inode.setattr(&Idmap::identity(), &Iattr {
        valid: ATTR_SIZE, size: maxbytes + 1, ..Default::default()
    }), Err(VfsError::Efbig));
    assert_eq!(inode.size(), maxbytes);
}
