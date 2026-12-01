//! Independent media checks after the production final-active-reference path.
use super::*;
use std::{path::PathBuf, process::Command};
use vfs::{CreateCtx, Dentry, File, FdTable, OpenFlags};
use ext4::superblock::{EXT4_VALID_FS, INCOMPAT_RECOVER, RO_COMPAT_ORPHAN_PRESENT,
    SUPERBLOCK_LEN, SUPERBLOCK_OFFSET, Superblock};

const IMAGE_BYTES: u64 = 32 * 1024 * 1024;
const SECTOR: u32 = 512;
const PAYLOAD: &[u8] = b"data survives final VFS deactivation\n";

struct Image(PathBuf);
impl Drop for Image { fn drop(&mut self) { let _ = std::fs::remove_file(&self.0); } }

impl Image {
    fn fresh(journal: bool) -> Self {
        let image = Self(std::env::temp_dir().join(format!("oxide-final-super-{}-{journal}.img", std::process::id())));
        std::fs::File::create(&image.0).unwrap().set_len(IMAGE_BYTES).unwrap();
        let features = if journal { "has_journal,orphan_file" } else { "^has_journal,^orphan_file" };
        let output = Command::new("mkfs.ext4").args(["-q", "-F", "-b", "4096", "-N", "1024", "-O", features])
            .arg(&image.0).output().expect("mkfs.ext4 is required for this media qualification");
        assert!(output.status.success(), "mkfs: {}", String::from_utf8_lossy(&output.stderr));
        image.check();
        image
    }

    fn check(&self) {
        let out = Command::new("e2fsck").args(["-f", "-n"]).arg(&self.0).output()
            .expect("e2fsck is required for this media qualification");
        assert!(out.status.success(), "e2fsck {:?}:\n{}\n{}", out.status.code(),
            String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
}

fn header(bytes: &[u8]) -> Superblock {
    let offset = SUPERBLOCK_OFFSET as usize;
    Superblock::parse(&bytes[offset..offset + SUPERBLOCK_LEN]).unwrap()
}

fn final_deactivation(journal: bool, minor: u32) {
    common::boot_hosted_pmm();
    let image = Image::fresh(journal);
    let fresh = std::fs::read(&image.0).unwrap();
    assert_ne!(header(&fresh).mount_state & EXT4_VALID_FS, 0);
    let disk = CrashDisk::new(&fresh, SECTOR);
    let dev = vfs::new_encode_dev(vfs::mkdev(241, minor)).into();
    let open = || Ext4Mount::get_tree_bdev(fs_type("ext4"), disk.clone(), dev,
        "fresh-test-device".into(), "", 0).unwrap();
    let first = open();
    let second = open();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(first.s_active(), 2);
    {
        let root = first.s_root_inode().unwrap();
        let table = FdTable::new();
        let ctx = CreateCtx::root();
        let keep = root.create_child("kept", 0o600, &ctx).unwrap();
        let file = File::new(keep.inode().clone(), Dentry::new_root(keep.inode().clone()), OpenFlags::O_RDWR);
        drop(keep);
        assert_eq!(file.pwrite(PAYLOAD, 0).unwrap(), PAYLOAD.len());
        table.close_sync(table.alloc(file).unwrap()).unwrap();

        let before = first.statfs().unwrap().f_ffree;
        let removed = root.create_child("removed", 0o600, &ctx).unwrap();
        let file = File::new(removed.inode().clone(), Dentry::new_root(removed.inode().clone()), OpenFlags::O_RDWR);
        drop(removed);
        assert_eq!(file.pwrite(b"unlinked but open", 0).unwrap(), 17);
        let fd = table.alloc(file.clone()).unwrap();
        root.unlink_child("removed").unwrap();
        assert_eq!(first.statfs().unwrap().f_ffree, before - 1);
        let mut bytes = [0; 17];
        assert_eq!(file.pread(&mut bytes, 0).unwrap(), bytes.len());
        assert_eq!(&bytes, b"unlinked but open");
        drop(file);
        table.close_sync(fd).unwrap();
        assert_eq!(first.statfs().unwrap().f_ffree, before, "last close must reclaim the orphan");
    }
    assert!(!second.deactivate_super());
    let mounted = header(&disk.snapshot());
    if journal { assert_ne!(mounted.feature_incompat & INCOMPAT_RECOVER, 0); }
    else { assert_eq!(mounted.mount_state & EXT4_VALID_FS, 0); }
    assert!(first.deactivate_super());
    assert_eq!(first.s_active(), 0);
    assert!(first.s_root_inode().is_none());
    let stopped = disk.snapshot();
    let sb = header(&stopped);
    assert_ne!(sb.mount_state & EXT4_VALID_FS, 0);
    assert_eq!(sb.feature_incompat & INCOMPAT_RECOVER, 0);
    assert_eq!(sb.feature_ro_compat & RO_COMPAT_ORPHAN_PRESENT, 0);
    std::fs::write(&image.0, stopped).unwrap();
    image.check();
    let read = Command::new("debugfs").args(["-R", "cat /kept"]).arg(&image.0).output().unwrap();
    assert!(read.status.success());
    assert_eq!(read.stdout, PAYLOAD, "independent reader must see persisted data");
}

#[test]
fn journalled_final_deactivation_reclaims_orphan_and_cleans_media() { final_deactivation(true, 75); }

#[test]
fn nojournal_final_deactivation_reclaims_orphan_and_cleans_media() { final_deactivation(false, 76); }
