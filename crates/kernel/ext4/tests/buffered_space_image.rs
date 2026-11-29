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

/// KI-0961. Preserved as an explicit opt-in until delayed allocation charges
/// the shared free-block pool when a new logical hole is first dirtied.
#[test]
#[ignore = "KI-0961: delayed allocations still exceed the filesystem capacity"]
fn delalloc_rejects_new_dirty_blocks_at_capacity() {
    common::boot_hosted_pmm();
    let image = include_bytes!("mini.img");
    for option in ["nodelalloc", "delalloc"] {
        let disk = common::crash::CrashDisk::new(image, 512);
        let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, option).unwrap();
        let mount: Arc<dyn FileSystem> = fs.clone();
        let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
        let inode = fs.state().create_at(b"/bounded", 0o600).unwrap();
        let bs = fs.state().mount.sb.block_size as usize;
        let bytes = vec![1; bs];
        let mut accepted = 0;
        let mut rejection = None;

        // Terminate one block past total media capacity even on a broken
        // filesystem. The guest version continues until ENOSPC.
        for offset in (0..image.len() + bs).step_by(bs) {
            match inode.write(offset as u64, &bytes) {
                Ok(n) => { assert_eq!(n, bs); accepted += n; }
                Err(err) => { rejection = Some(err); break; }
            }
        }
        eprintln!("{option} accepted {accepted} bytes on a {}-byte disk, errno {rejection:?}", image.len());
        assert_eq!(rejection, Some(vfs::VfsError::Enospc), "{option} must stop when no backing block remains");
    }
}
