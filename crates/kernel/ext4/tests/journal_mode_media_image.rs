//! Independently formatted journal-mode combinations survive mutation and reopen.
extern crate alloc;
mod common;

use common::{crash::CrashDisk, fsck::e2fsck_clean};
use ext4::{mount_opts::DataMode, rootfs::Ext4Mount};
use std::{fs, process::Command, sync::{Arc, atomic::{AtomicU32, Ordering}}};
use vfs::fs::FileSystem;

const SECTOR: u32 = 512;

struct TempImage(std::path::PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

fn format_image(label: &str, journal: bool) -> Vec<u8> {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let path = std::env::temp_dir().join(format!("oxide-journal-mode-{label}-{}-{}.img",
        std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let image = TempImage(path);
    fs::File::create_new(&image.0).unwrap().set_len(64 << 20).unwrap();
    let features = if journal {
        "none,has_journal,extent,filetype,64bit,metadata_csum"
    } else {
        "none,extent,filetype,64bit,metadata_csum"
    };
    let output = Command::new("mke2fs").args(["-q", "-F", "-t", "ext4", "-b", "1024",
        "-I", "256", "-N", "4096", "-m", "0", "-O", features,
        "-E", "lazy_itable_init=0"]).arg(&image.0).output().unwrap();
    assert!(output.status.success(), "mke2fs {label}: {}", String::from_utf8_lossy(&output.stderr));
    fs::read(&image.0).unwrap()
}

fn exercise(label: &str, image: Vec<u8>, options: &str, expected: DataMode) {
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(&image, SECTOR);
    let ino;
    {
        let fs = Ext4Mount::open_with_data(disk.clone(), None, options)
            .unwrap_or_else(|e| panic!("{label} mount: {e:?}"));
        assert_eq!(fs.state().mount.behaviour().data, expected, "{label}");
        let filesystem: Arc<dyn FileSystem> = fs.clone();
        let sb = common::realize_sb(filesystem, fs.root(), 0x4A00_0000 + label.len() as u64,
            format!("journal-{label}"));
        ino = fs.state().mount.create_file(2, b"mode-data", 0o640, 0, 0).unwrap();
        let bs = u64::from(fs.state().mount.sb.block_size);
        fs.state().mount.write_at(ino, bs - 13, &vec![label.as_bytes()[0]; bs as usize + 29]).unwrap();
        sb.sync_fs(true).unwrap();
        common::unmount(&sb);
    }
    {
        let reopened = Ext4Mount::open_with_data(disk.clone(), None, options)
            .unwrap_or_else(|e| panic!("{label} reopen: {e:?}"));
        assert_eq!(reopened.state().mount.behaviour().data, expected, "{label} reopen mode");
        let inode = reopened.state().mount.read_inode(ino).unwrap();
        let bs = reopened.state().mount.sb.block_size as usize;
        assert_eq!(inode.size, (2 * bs + 16) as u64, "{label}");
        assert_eq!(&reopened.state().mount.read_file_block(&inode, 0).unwrap()[bs - 13..],
            &vec![label.as_bytes()[0]; 13], "{label}");
        assert_eq!(reopened.state().mount.read_file_block(&inode, 1).unwrap(),
            vec![label.as_bytes()[0]; bs], "{label}");
        assert_eq!(&reopened.state().mount.read_file_block(&inode, 2).unwrap()[..16],
            &vec![label.as_bytes()[0]; 16], "{label}");
    }
    assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true), "{label}");
}

#[test]
fn independently_formatted_journal_modes_mutate_reopen_and_stay_clean() {
    let image = format_image("journal", true);
    for (label, options, mode) in [
        ("ordered", "data=ordered,journal_checksum,barrier", DataMode::Ordered),
        ("writeback", "data=writeback,nojournal_checksum,nobarrier", DataMode::Writeback),
        ("journal", "data=journal,journal_checksum,barrier", DataMode::Journal),
        ("async", "data=journal,journal_async_commit,barrier", DataMode::Journal),
    ] {
        exercise(label, image.clone(), options, mode);
    }
}

#[test]
fn independently_formatted_nojournal_media_mutates_reopens_and_stays_clean() {
    exercise("nojournal", format_image("nojournal", false), "barrier", DataMode::Writeback);
}
