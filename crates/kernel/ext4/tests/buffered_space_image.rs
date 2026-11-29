//! Bounded ext4 write admission on the one-MiB fixture.
extern crate alloc;
mod common;

use std::sync::Arc;
use vfs::fs::FileSystem;

#[test]
fn nodelalloc_reports_bytes_written_before_enospc() {
    common::boot_hosted_pmm();
    let image = include_bytes!("mini.img");
    let disk = common::crash::CrashDisk::new(image, 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "nodelalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let inode = fs.state().create_at(b"/bounded", 0o600).unwrap();

    assert_eq!(inode.write(8192, &[]), Ok(0));
    assert_eq!(inode.size(), 0);
    let bytes = vec![0x5a; image.len()];
    let done = inode.write(0, &bytes).expect("return the prefix copied before ENOSPC");
    assert!(done > 0 && done < bytes.len());
    assert_eq!(inode.size(), done as u64);
    assert_eq!(inode.write(done as u64, &[1]), Err(vfs::VfsError::Enospc));
    let mut last = [0];
    assert_eq!(inode.read(done as u64 - 1, &mut last), Ok(1));
    assert_eq!(last, [0x5a]);
}
