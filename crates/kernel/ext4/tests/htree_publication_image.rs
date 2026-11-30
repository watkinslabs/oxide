//! Directory structural publication preserves existing names across preparation errors.
extern crate alloc;
mod common;

use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Clone, Copy)]
enum Growth { Conversion, Leaf, Root }

struct Baseline {
    image: Vec<u8>,
    directory: u32,
    target: u32,
    names: Vec<Vec<u8>>,
    pending: Vec<u8>,
}

fn baseline(kind: Growth) -> Baseline {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let directory = m.create_dir(2, b"indexed", 0o755, 0, 0).unwrap();
    let target = m.create_file(2, b"target", 0o600, 0, 0).unwrap();
    let mut names = Vec::new();
    for i in 0..2048 {
        let pending = format!("entry-{i:04}-{}", "x".repeat(176)).into_bytes();
        let before = m.read_inode(directory).unwrap();
        let before_root = m.read_file_block_meta(&before, 0).unwrap();
        let image = disk.snapshot();
        m.dir_link(directory, &pending, target, ext4::dir::DT_REG).unwrap();
        m.adjust_nlink(target, 1).unwrap();
        let after = m.read_inode(directory).unwrap();
        let after_root = m.read_file_block_meta(&after, 0).unwrap();
        let grew = match kind {
            Growth::Conversion => before.i_flags & ext4::EXT4_INDEX_FL == 0 && after.i_flags & ext4::EXT4_INDEX_FL != 0,
            Growth::Leaf => before.i_flags & ext4::EXT4_INDEX_FL != 0 && before.size < after.size,
            Growth::Root => before.i_flags & ext4::EXT4_INDEX_FL != 0 && before_root[0x1e] < after_root[0x1e],
        };
        if grew { return Baseline { image, directory, target, names, pending }; }
        names.push(pending);
    }
    panic!("fixture did not reach requested directory growth");
}

fn check_media(bytes: &[u8]) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let path = std::env::temp_dir().join(format!("oxide-htree-publication-{}-{}.img",
        std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&path, bytes).unwrap();
    let result = std::process::Command::new("e2fsck").args(["-f", "-n"]).arg(&path).output();
    std::fs::remove_file(path).unwrap();
    let result = result.expect("e2fsck required for structural persistence qualification");
    assert!(result.status.success(), "{}\n{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

fn preparation_failures(kind: Growth) {
    let baseline = baseline(kind);
    let mut failures = 0;
    let mut completed = false;
    for writes in 0..20 {
        let disk = common::crash::CrashDisk::new(&baseline.image, 512);
        let m = ext4::Mount::open(disk.clone()).unwrap();
        let before = m.read_inode(baseline.directory).unwrap();
        let free = m.state_free_blocks();
        m.begin_batch();
        m.fail_metadata_write_after_for_tests(writes);
        match m.dir_link(baseline.directory, &baseline.pending, baseline.target, ext4::dir::DT_REG) {
            Ok(()) => { completed = true; break; }
            Err(ext4::MountError::BlockIo) => failures += 1,
            other => panic!("unexpected failure at write {writes}: {other:?}"),
        }
        let current = m.read_inode(baseline.directory).unwrap();
        for name in &baseline.names {
            assert_eq!(m.lookup_in_dir(&current, name), Ok(baseline.target),
                "existing name lost after preparation write {writes}: {}", String::from_utf8_lossy(name));
        }
        assert_eq!(m.lookup_in_dir(&current, &baseline.pending), Err(ext4::MountError::NotFound));
        m.commit_batch().unwrap();
        // Completed independent capacity growth may remain. An unpublished
        // append must release its allocation and leave the old mapping intact.
        if (current.size, current.i_flags) == (before.size, before.i_flags) {
            assert_eq!(m.state_free_blocks(), free, "unpublished allocation leaked at write {writes}");
        }
        check_media(&disk.snapshot());
    }
    assert!(completed, "fault sweep must reach a successful preparation boundary");
    assert!(failures >= 3, "fault sweep must enter the structural metadata preparation");
}

#[test]
fn linear_to_indexed_preparation_failure_preserves_all_names() { preparation_failures(Growth::Conversion); }

#[test]
fn leaf_split_preparation_failure_preserves_all_names() { preparation_failures(Growth::Leaf); }

#[test]
fn root_growth_preparation_failure_preserves_all_names() { preparation_failures(Growth::Root); }
