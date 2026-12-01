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

fn preparation_failures(kind: Growth) { verify_fault_cuts(baseline(kind)); }

fn verify_fault_cuts(baseline: Baseline) {
    let mut failures = 0;
    let mut completed = false;
    for writes in 0..48 {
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

/// A legal sparse index topology needs only one branch at each interior
/// level. Promote a populated, one-level index by wrapping its root child
/// in a real allocated interior block, then let ordinary insertion fill it.
#[test]
fn largedir_interior_split_updates_its_immediate_parent_and_survives_faults() {
    common::boot_hosted_pmm();
    let mut image = include_bytes!("mini-j.img").to_vec();
    let features = u32::from_le_bytes(image[1120..1124].try_into().unwrap());
    image[1120..1124].copy_from_slice(&(features | ext4::superblock::INCOMPAT_LARGEDIR).to_le_bytes());
    let disk = common::crash::CrashDisk::new(&image, 512);
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let directory = m.create_dir(2, b"deep", 0o755, 0, 0).unwrap();
    let target = m.create_file(2, b"target", 0o600, 0, 0).unwrap();
    let mut names = Vec::new();
    let mut middle = None;
    m.begin_batch();
    for i in 0..2048 {
        let width = [25, 160, 238][i % 3];
        let pending = format!("deep-{i:04}-{}", "x".repeat(width)).into_bytes();
        let raw = m.read_inode(directory).unwrap();
        let mut root = m.read_file_block_meta(&raw, 0).unwrap();
        if raw.i_flags & ext4::EXT4_INDEX_FL != 0 && root[0x1e] == 1 && middle.is_none() {
            let mut node = vec![0; m.sb.block_size as usize];
            node[4..6].copy_from_slice(&(m.sb.block_size as u16).to_le_bytes());
            node[8..10].copy_from_slice(&((m.sb.block_size as u16 - 8) / 8).to_le_bytes());
            node[10..12].copy_from_slice(&1u16.to_le_bytes());
            node[12..16].copy_from_slice(&root[36..40]);
            let at = m.append_block(directory, &node).unwrap();
            root[0x1e] = 2;
            root[36..40].copy_from_slice(&at.to_le_bytes());
            m.write_file_block_meta(&raw, 0, &root).unwrap();
            middle = Some(at);
            m.commit_batch().unwrap();
            check_media(&disk.snapshot());
            m.begin_batch();
        }
        let cut = middle.and_then(|at| {
            let raw = m.read_inode(directory).unwrap();
            let parent = m.read_file_block_meta(&raw, at).unwrap();
            let bottom = u32::from_le_bytes(parent[12..16].try_into().unwrap());
            let node = m.read_file_block_meta(&raw, bottom).unwrap();
            if node[8..10] != node[10..12] { return None; }
            m.commit_batch().unwrap();
            let snapshot = disk.snapshot();
            m.begin_batch();
            Some((at, snapshot))
        });
        m.dir_link(directory, &pending, target, ext4::dir::DT_REG).unwrap();
        m.adjust_nlink(target, 1).unwrap();
        if let Some((at, image)) = cut {
            let current = m.read_inode(directory).unwrap();
            let root = m.read_file_block_meta(&current, 0).unwrap();
            assert_eq!(u16::from_le_bytes(root[34..36].try_into().unwrap()), 1,
                "root must continue pointing only at the intermediate index");
            let parent = m.read_file_block_meta(&current, at).unwrap();
            if u16::from_le_bytes(parent[10..12].try_into().unwrap()) == 2 {
                m.commit_batch().unwrap();
                let after = disk.snapshot();
                check_media(&after);
                let reopened = ext4::Mount::open(common::crash::CrashDisk::new(&after, 512)).unwrap();
                let dir = reopened.read_inode(directory).unwrap();
                for name in names.iter().chain(core::iter::once(&pending)) {
                    assert_eq!(reopened.lookup_in_dir(&dir, name), Ok(target));
                }
                return verify_fault_cuts(Baseline { image, directory, target, names, pending });
            }
        }
        names.push(pending);
    }
    panic!("fixture did not split the deepest interior node");
}
