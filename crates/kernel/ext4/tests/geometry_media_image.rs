//! Independently formatted geometry matrix and malformed-media bounds.
extern crate alloc;
mod common;

use common::{crash::CrashDisk, fsck::e2fsck_clean};
use ext4::{Mount, Superblock, superblock::{SUPERBLOCK_LEN, SUPERBLOCK_OFFSET}};
use std::{fs, process::Command, sync::atomic::{AtomicU32, Ordering}};

const SECTOR: u32 = 512;

struct TempImage(std::path::PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

fn format_image(label: &str, bytes: u64, block: u32, groups: Option<u32>, features: &str) -> Vec<u8> {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let path = std::env::temp_dir().join(format!("oxide-geometry-{label}-{}-{}.img",
        std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let image = TempImage(path);
    fs::File::create_new(&image.0).unwrap().set_len(bytes).unwrap();
    let mut command = Command::new("mke2fs");
    command.args(["-q", "-F", "-t", "ext4", "-b", &block.to_string(), "-I", "256",
        "-N", "512", "-m", "0", "-O", features, "-E", "lazy_itable_init=0"]);
    if let Some(groups) = groups { command.args(["-g", &groups.to_string()]); }
    let output = command.arg(&image.0).output().expect("mke2fs required for geometry qualification");
    assert!(output.status.success(), "mke2fs {label}: {}", String::from_utf8_lossy(&output.stderr));
    fs::read(&image.0).unwrap()
}

#[test]
fn formatted_geometry_matrix_mutates_reopens_and_stays_clean() {
    let cases = [
        ("1k-sparse", 32 << 20, 1024, None,
            "none,extent,filetype,sparse_super,large_file,huge_file"),
        ("2k-flex", 32 << 20, 2048, Some(1024),
            "none,extent,filetype,64bit,flex_bg,sparse_super,large_file,huge_file,metadata_csum"),
        ("4k-meta", 72 << 20, 4096, Some(256),
            "none,extent,filetype,64bit,flex_bg,meta_bg,sparse_super,large_file,huge_file,metadata_csum"),
        ("64k-sparse2", 64 << 20, 65536, None,
            "none,extent,filetype,64bit,flex_bg,sparse_super2,large_file,huge_file,metadata_csum"),
    ];
    for (label, bytes, block, groups, features) in cases {
        let disk = CrashDisk::new(&format_image(label, bytes, block, groups, features), SECTOR);
        let ino;
        {
            let mount = Mount::open(disk.clone()).unwrap_or_else(|e| panic!("{label} mount: {e:?}"));
            assert_eq!(mount.sb.block_size, block, "{label}");
            ino = mount.create_file(2, b"geometry-file", 0o640, 0, 0).unwrap();
            let payload = vec![block as u8 ^ 0x5a; block as usize + 17];
            mount.write_at(ino, u64::from(block) - 7, &payload).unwrap();
        }
        {
            let reopened = Mount::open(disk.clone()).unwrap_or_else(|e| panic!("{label} reopen: {e:?}"));
            let raw = reopened.read_inode(ino).unwrap();
            assert_eq!(raw.size, 2 * u64::from(block) + 10, "{label}");
            let first = reopened.read_file_block(&raw, 0).unwrap();
            let second = reopened.read_file_block(&raw, 1).unwrap();
            let third = reopened.read_file_block(&raw, 2).unwrap();
            assert_eq!(&first[block as usize - 7..], &vec![block as u8 ^ 0x5a; 7], "{label}");
            assert_eq!(&second[..block as usize], &vec![block as u8 ^ 0x5a; block as usize], "{label}");
            assert_eq!(&third[..10], &vec![block as u8 ^ 0x5a; 10], "{label}");
        }
        assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true), "{label}");
    }
}

#[test]
fn formatted_media_rejects_declared_geometry_beyond_its_device() {
    let mut image = format_image("short-device", 32 << 20, 4096, Some(1024),
        "none,extent,filetype,64bit,flex_bg,sparse_super,large_file,huge_file,metadata_csum");
    image.truncate(image.len() / 2);
    let disk = CrashDisk::new(&image, SECTOR);
    let before = disk.snapshot();
    assert!(Mount::open(disk.clone()).is_err());
    assert_eq!(disk.snapshot(), before, "failed admission must not mutate media");
}

#[test]
fn checksummed_media_rejects_inconsistent_group_inode_count() {
    let mut image = format_image("bad-inodes", 32 << 20, 4096, Some(1024),
        "none,extent,filetype,64bit,flex_bg,sparse_super,large_file,huge_file,metadata_csum");
    let offset = SUPERBLOCK_OFFSET as usize;
    let end = offset + SUPERBLOCK_LEN;
    let count = u32::from_le_bytes(image[offset..offset + 4].try_into().unwrap());
    image[offset..offset + 4].copy_from_slice(&(count + 1).to_le_bytes());
    let parsed = Superblock::parse(&image[offset..end]).unwrap();
    ext4::csum::stamp_superblock_csum(&parsed, &mut image[offset..end]);
    let disk = CrashDisk::new(&image, SECTOR);
    let before = disk.snapshot();
    assert!(Mount::open(disk.clone()).is_err());
    assert_eq!(disk.snapshot(), before, "geometry rejection must precede writes");
}
