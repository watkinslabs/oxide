extern crate alloc;
mod common;

use std::sync::Arc;
use vfs::{CreateCtx, fs::FileSystem};

#[test]
fn parent_group_is_a_raw_filesystem_gid_on_an_idmapped_mount() {
    common::boot_hosted_pmm();
    for (opts, expected_gid, child_setgid) in [
        ("bsdgroups", 313, false), ("sysvgroups,grpid", 313, false),
        ("grpid,nogrpid", 1000, true),
    ] {
        let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
        let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, opts).unwrap();
        let owner: Arc<dyn FileSystem> = fs.clone();
        let _sb = common::realize_sb(owner.clone(), owner.root(), 7, "ext4".into());
        let m = &fs.state().mount;
        let idmap = vfs::Idmap::uniform(1000, 0, 100);
        let ctx = CreateCtx { idmap: &idmap, cred: &vfs::Cred::root(), umask: 0o022 };
        for setgid in [false, true] {
            let name = if setgid { b"setgid".as_slice() } else { b"plain".as_slice() };
            let mode = if setgid { 0o2777 } else { 0o777 };
            let dir = m.create_dir(2, name, mode, 0, 313).unwrap();
            let parent = fs.state().wrap_any_ino(dir).unwrap();
            let child = parent.mkdir("child", 0o777, &ctx).unwrap();
            let raw = m.read_inode(child.ino() as u32).unwrap();
            assert_eq!(raw.uid, 1000, "caller uid must map into filesystem ids");
            assert_eq!(raw.gid, if setgid { 313 } else { expected_gid }, "{opts}");
            assert_eq!(raw.mode & 0o2777, if setgid && child_setgid { 0o2755 } else { 0o755 }, "{opts}");
        }
    }
}
