//! Independently formatted inode and namespace layouts survive Oxide mutation.
extern crate alloc;
mod common;

use common::{crash::CrashDisk, fsck::e2fsck_clean};
use ext4::Mount;
use std::{fs, process::Command, sync::atomic::{AtomicU32, Ordering}};

const SECTOR: u32 = 512;
const EXTENTS: u32 = ext4::inode::EXT4_EXTENTS_FL;
const INLINE: u32 = ext4::inode::EXT4_INLINE_DATA_FL;

struct TempFile(std::path::PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

fn temp_file(label: &str, suffix: &str) -> TempFile {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    TempFile(std::env::temp_dir().join(format!("oxide-format-{label}-{}-{}.{}",
        std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed), suffix)))
}

fn formatted(label: &str, features: &str) -> TempFile {
    let image = temp_file(label, "img");
    fs::File::create_new(&image.0).unwrap().set_len(64 << 20).unwrap();
    let output = Command::new("mke2fs").args(["-q", "-F", "-t", "ext4", "-b", "1024",
        "-I", "256", "-N", "4096", "-m", "0", "-O", features,
        "-E", "lazy_itable_init=0"]).arg(&image.0).output().unwrap();
    assert!(output.status.success(), "mke2fs {label}: {}", String::from_utf8_lossy(&output.stderr));
    image
}

fn debugfs(image: &TempFile, request: &str) {
    let output = Command::new("debugfs").args(["-w", "-R", request]).arg(&image.0).output().unwrap();
    assert!(output.status.success(), "debugfs {request}: {}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn legacy_and_extent_files_retain_their_distinct_mapping_formats() {
    for (label, features, extent) in [
        ("legacy", "none,filetype,sparse_super,large_file", false),
        ("extent", "none,extent,filetype,sparse_super,large_file", true),
    ] {
        let image = formatted(label, features);
        let source = temp_file(label, "data");
        let payload: Vec<u8> = (0..300 * 1024).map(|n| (n as u8).wrapping_mul(37)).collect();
        fs::write(&source.0, &payload).unwrap();
        debugfs(&image, &format!("write {} /mapped", source.0.display()));
        let disk = CrashDisk::new(&fs::read(&image.0).unwrap(), SECTOR);
        let ino;
        {
            let mount = Mount::open(disk.clone()).unwrap();
            ino = mount.lookup_path(b"/mapped").unwrap();
            assert_eq!(mount.read_inode(ino).unwrap().i_flags & EXTENTS != 0, extent, "{label}");
            mount.write_at(ino, 12 * 1024 + 17, b"DIRECT-OR-INDIRECT").unwrap();
            mount.write_at(ino, 1300 * 1024 + 29, b"DOUBLE-OR-EXTENT").unwrap();
            mount.commit_batch().unwrap();
            mount.mark_state_clean().unwrap();
        }
        {
            let reopened = Mount::open(disk.clone()).unwrap();
            let inode = reopened.read_inode(ino).unwrap();
            assert_eq!(inode.i_flags & EXTENTS != 0, extent, "{label} changed mapping format");
            assert_eq!(&reopened.read_file_block(&inode, 12).unwrap()[17..35], b"DIRECT-OR-INDIRECT");
            assert_eq!(&reopened.read_file_block(&inode, 1300).unwrap()[29..45], b"DOUBLE-OR-EXTENT");
            reopened.mark_state_clean().unwrap();
        }
        assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true), "{label}");
    }
}

#[test]
fn inline_file_directory_and_fast_symlink_retain_their_storage_classes() {
    let image = formatted("inline", "inline_data,dir_index,^has_journal,^64bit");
    let source = temp_file("inline", "data");
    fs::write(&source.0, b"independently-seeded-inline-bytes").unwrap();
    debugfs(&image, "mkdir /inline-dir");
    debugfs(&image, &format!("write {} /inline-file", source.0.display()));
    debugfs(&image, "symlink /fast-link inline-file");
    let disk = CrashDisk::new(&fs::read(&image.0).unwrap(), SECTOR);
    let (file, dir, link, child);
    {
        let mount = Mount::open(disk.clone()).unwrap();
        file = mount.lookup_path(b"/inline-file").unwrap();
        dir = mount.lookup_path(b"/inline-dir").unwrap();
        link = mount.lookup_in_dir(&mount.read_inode(2).unwrap(), b"fast-link").unwrap();
        assert_ne!(mount.read_inode(file).unwrap().i_flags & INLINE, 0);
        assert_ne!(mount.read_inode(dir).unwrap().i_flags & INLINE, 0);
        assert_eq!(mount.read_inode(link).unwrap().fast_symlink_target(), Some(&b"inline-file"[..]));
        mount.write_at(file, 7, b"OXIDE").unwrap();
        child = mount.create_file(dir, b"child", 0o640, 0, 0).unwrap();
        mount.write_at(child, 0, b"child-data").unwrap();
        mount.commit_batch().unwrap();
        mount.mark_state_clean().unwrap();
    }
    {
        let reopened = Mount::open(disk.clone()).unwrap();
        let inline_file = reopened.read_inode(file).unwrap();
        assert_ne!(inline_file.i_flags & INLINE, 0, "small write converted inline file");
        assert_eq!(&reopened.read_file_block(&inline_file, 0).unwrap()[7..12], b"OXIDE");
        assert_ne!(reopened.read_inode(dir).unwrap().i_flags & INLINE, 0,
            "fitting child converted inline directory");
        assert_eq!(reopened.lookup_in_dir(&reopened.read_inode(dir).unwrap(), b"child"), Ok(child));
        assert_eq!(&reopened.read_file_block(&reopened.read_inode(child).unwrap(), 0).unwrap()[..10], b"child-data");
        assert_eq!(reopened.read_inode(link).unwrap().fast_symlink_target(), Some(&b"inline-file"[..]));
        reopened.mark_state_clean().unwrap();
    }
    assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true));
}
