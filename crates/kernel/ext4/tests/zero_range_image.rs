//! ZERO_RANGE through the normal inode operation, including preallocation,
//! sparse growth, discontiguous mappings and the resulting on-disk bitmap.
extern crate alloc;
mod common;

use common::crash::CrashDisk;
use ext4::rootfs::Ext4Mount;
use std::{fs, io::Write, process::Command, sync::Arc};
use vfs::{fs::FileSystem, uapi::{FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE, FALLOC_FL_WRITE_ZEROES, FALLOC_FL_ZERO_RANGE}};

const IMAGE: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;

#[test]
fn zero_ranges_preserve_edge_bytes_and_physical_allocation() {
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let fs = Ext4Mount::open(disk.clone()).unwrap();
    let vfs: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(vfs.clone(), vfs.root(), 0x5348_4654, String::from("ext4"));
    let m = &fs.state().mount;
    let bs = u64::from(m.sb.block_size);
    let ino = m.create_file(2, b"zerorange", 0o644, 0, 0).unwrap();
    m.truncate_inode(ino, 24 * bs).unwrap();
    assert!(m.extent_map(ino).unwrap().is_empty(), "growth allocated its EOF block");

    // Each gap creates another extent, crossing the inline root's capacity.
    for logical in (0..20).step_by(2) {
        m.write_at(ino, logical * bs, &vec![0x5a; bs as usize]).unwrap();
    }
    let inode = fs.state().wrap_file(ino).unwrap();
    let before = m.extent_map(ino).unwrap();
    inode.fallocate(FALLOC_FL_ZERO_RANGE, 7, 4 * bs).unwrap();
    let after = m.extent_map(ino).unwrap();
    let mapping = |map: &[(u32, u64, u32, bool)], lb: u32| {
        map.iter().find(|&&(start, _, count, _)| lb >= start && lb - start < count)
            .map(|&(start, phys, _, unwritten)| (phys + u64::from(lb - start), unwritten))
    };
    for lb in 0..5 {
        let (phys, unwritten) = mapping(&after, lb).unwrap();
        assert_eq!(unwritten, (1..4).contains(&lb));
        if let Some((original, _)) = mapping(&before, lb) { assert_eq!(phys, original); }
        let data = m.read_file_block(&m.read_inode(ino).unwrap(), lb).unwrap();
        for (i, &byte) in data.iter().enumerate() {
            let pos = u64::from(lb) * bs + i as u64;
            assert_eq!(byte, if (7..4 * bs + 7).contains(&pos) { 0 } else { 0x5a });
        }
    }
    inode.fallocate(FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE, 26 * bs, 2 * bs).unwrap();
    assert_eq!(m.read_inode(ino).unwrap().size, 24 * bs);
    assert!(mapping(&m.extent_map(ino).unwrap(), 27).unwrap().1);
    inode.fallocate(FALLOC_FL_WRITE_ZEROES, bs, bs).unwrap();
    assert!(!mapping(&m.extent_map(ino).unwrap(), 1).unwrap().1);
    assert!(m.read_file_block(&m.read_inode(ino).unwrap(), 1).unwrap().iter().all(|b| *b == 0));
    // Exercise the other unwritten -> initialized path with an external tree.
    m.write_at(ino, 2 * bs, &[0x43]).unwrap();
    m.truncate_inode(ino, 0).unwrap();
    m.commit_batch().unwrap();
    let path = std::env::temp_dir().join(format!("oxide-zero-range-{}.img", std::process::id()));
    fs::File::create_new(&path).unwrap().write_all(&disk.snapshot()).unwrap();
    let check = Command::new("e2fsck").arg("-fn").arg(&path).output().unwrap();
    fs::remove_file(path).unwrap();
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stdout));
}

#[test]
fn buffered_partial_zero_reaches_readers_and_shared_frames() {
    check_buffered_partial_zero(FALLOC_FL_ZERO_RANGE);
}

#[test]
fn buffered_partial_punch_reaches_readers_and_shared_frames() {
    check_buffered_partial_zero(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE);
}

fn check_buffered_partial_zero(mode: u32) {
    common::boot_hosted_pmm();
    let fs = Ext4Mount::open(CrashDisk::new(IMAGE, SECTOR)).unwrap();
    let vfs: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(vfs.clone(), vfs.root(), 0x5348_4654, String::from("ext4"));
    let m = &fs.state().mount;
    let ino = m.create_file(2, b"cached-zero", 0o644, 0, 0).unwrap();
    let inode = fs.state().wrap_file(ino).unwrap();
    let mut expected = vec![0xcd; m.sb.block_size as usize];
    inode.write(0, &expected).unwrap();
    let mapping = inode.i_mapping().unwrap();
    let pa = mapping.shared_frame(0).unwrap().unwrap().pa;
    inode.fallocate(mode, 128, 128).unwrap();
    expected[128..256].fill(0);
    let mut data = vec![0; expected.len()];
    assert_eq!(inode.read(0, &mut data).unwrap(), data.len());
    assert_eq!(&data[128..256], &expected[128..256]);
    assert_eq!(data, expected);
    assert_eq!(mapping.shared_frame(0).unwrap().unwrap().pa, pa);
    assert_eq!(m.read_file_block(&m.read_inode(ino).unwrap(), 0).unwrap(), expected);
}

#[test]
fn partial_punch_preserves_holes_and_unwritten_mappings() {
    let mount = ext4::Mount::open(CrashDisk::new(IMAGE, SECTOR)).unwrap();
    let bs = u64::from(mount.sb.block_size);
    let ino = mount.create_file(2, b"punch-edges", 0o644, 0, 0).unwrap();
    mount.write_at(ino, 0, &vec![0xab; bs as usize]).unwrap();
    mount.truncate_inode(ino, bs * 3).unwrap();
    mount.fallocate_inode(ino, bs * 2, bs, true).unwrap();
    let before = mount.extent_map(ino).unwrap();
    for block in 0..3 {
        mount.punch_hole_inode(ino, block * bs + 7, 12).unwrap();
        assert_eq!(mount.extent_map(ino).unwrap(), before, "block {block} changed allocation or state");
    }
    let mut data = vec![0xab; bs as usize];
    data[7..19].fill(0);
    let raw = mount.read_inode(ino).unwrap();
    assert_eq!(mount.read_file_block(&raw, 0).unwrap(), data);
    assert_eq!(raw.size, bs * 3);
}

#[test]
fn full_punch_discards_an_unmapped_cached_page() {
    common::boot_hosted_pmm();
    let fs = Ext4Mount::open(CrashDisk::new(IMAGE, SECTOR)).unwrap();
    let st = fs.state();
    let inode = st.create_at(b"/punch-page", 0o644).unwrap();
    let size = hal::PAGE_SIZE_BYTES;
    inode.write(0, &vec![0xab; size as usize]).unwrap();
    let cache = inode.i_mapping().unwrap();
    assert!(cache.mincore_page(0));
    inode.fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, size).unwrap();
    assert!(!cache.mincore_page(0));
}

#[test]
fn truncate_retains_dirty_prefix_and_zeroes_the_shared_tail() {
    common::boot_hosted_pmm();
    let fs = Ext4Mount::open(CrashDisk::new(IMAGE, SECTOR)).unwrap();
    let vfs: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(vfs.clone(), vfs.root(), 0x5348_4654, String::from("ext4"));
    let m = &fs.state().mount;
    let ino = m.create_file(2, b"truncate-tail", 0o644, 0, 0).unwrap();
    let inode = fs.state().wrap_file(ino).unwrap();
    let enough = 2 * hal::PAGE_SIZE_BYTES as usize;
    inode.write(0, &vec![0xa6; enough]).unwrap();
    let mapping = inode.i_mapping().unwrap();
    let prior_frame = mapping.shared_frame(0).unwrap().unwrap();
    inode.truncate(173).unwrap();
    let mut prefix = [0; 173];
    assert_eq!(inode.read(0, &mut prefix), Ok(prefix.len()));
    assert_eq!(prefix, [0xa6; 173]);
    assert_eq!(mapping.shared_frame(0).unwrap().unwrap().pa, prior_frame.pa);
    inode.truncate(enough as u64).unwrap();
    let mut tail = vec![0xbb; enough - 173];
    assert_eq!(inode.read(173, &mut tail), Ok(tail.len()));
    assert!(tail.iter().all(|&b| b == 0));
    mapping.writeback().unwrap();
    let raw = m.read_inode(ino).unwrap();
    let image = m.read_file_block(&raw, 0).unwrap();
    assert_eq!(&image[..173], &prefix);
    assert!(image[173..].iter().all(|&b| b == 0));
}

#[test]
fn preallocation_preserves_dirty_pages_and_live_eof() {
    common::boot_hosted_pmm();
    let fs = Ext4Mount::open(CrashDisk::new(IMAGE, SECTOR)).unwrap();
    let vfs: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(vfs.clone(), vfs.root(), 0x5348_4654, String::from("ext4"));
    let m = &fs.state().mount;
    let ino = m.create_file(2, b"prealloc-dirty", 0o644, 0, 0).unwrap();
    let inode = fs.state().wrap_file(ino).unwrap();
    let pg = hal::PAGE_SIZE_BYTES as usize;
    let bytes = vec![0xa7; 2 * pg];
    assert_eq!(inode.write(0, &bytes), Ok(bytes.len()));
    let mapping = inode.i_mapping().unwrap();
    let prior_frame = mapping.shared_frame(0).unwrap().unwrap();
    inode.fallocate(FALLOC_FL_KEEP_SIZE, 0, pg as u64).unwrap();
    assert_eq!(inode.size(), bytes.len() as u64);
    assert_eq!(mapping.shared_frame(0).unwrap().unwrap().pa, prior_frame.pa);
    let mut got = vec![0; bytes.len()];
    assert_eq!(inode.read(0, &mut got), Ok(got.len()));
    assert_eq!(got, bytes);
    mapping.writeback().unwrap();
    let raw = m.read_inode(ino).unwrap();
    assert_eq!(raw.size, bytes.len() as u64);
    let blocks = bytes.len() / m.sb.block_size as usize;
    for i in 0..blocks {
        assert!(m.read_file_block(&raw, i as u32).unwrap().iter().all(|&b| b == 0xa7));
    }
}

#[test]
fn truncate_at_buffered_eof_discards_keep_size_extents_while_growth_keeps_them() {
    common::boot_hosted_pmm();
    let fs = Ext4Mount::open(CrashDisk::new(IMAGE, SECTOR)).unwrap();
    let vfs: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(vfs.clone(), vfs.root(), 0x5348_4654, String::from("ext4"));
    let m = &fs.state().mount;
    let bs = u64::from(m.sb.block_size);

    for (name, use_setattr) in [(b"setattr".as_slice(), true), (b"truncate".as_slice(), false)] {
        let ino = m.create_file(2, name, 0o644, 0, 0).unwrap();
        let inode = fs.state().wrap_file(ino).unwrap();
        let truncate = |size| {
            if use_setattr {
                inode.setattr(&vfs::idmap::Idmap::identity(), &vfs::Iattr {
                    valid: vfs::ATTR_SIZE, size, ..Default::default()
                })
            } else {
                inode.truncate(size)
            }
        };
        let block_states = || {
            let mut states = Vec::new();
            inode.fiemap(0, u64::MAX, &mut |extent| {
                assert_eq!(extent.logical, bs * states.len() as u64);
                let unwritten = extent.flags & vfs::inode::FIEMAP_EXTENT_UNWRITTEN != 0;
                states.resize(states.len() + (extent.length / bs) as usize, unwritten);
                true
            }).unwrap();
            states
        };

        inode.fallocate(FALLOC_FL_KEEP_SIZE, 0, 10 * bs).unwrap();
        inode.write(0, &vec![0xad; (5 * bs) as usize]).unwrap();
        assert_eq!(inode.size(), 5 * bs);
        assert!(m.read_inode(ino).unwrap().size < inode.size());
        truncate(5 * bs).unwrap();
        inode.i_mapping().unwrap().writeback().unwrap();
        assert_eq!(block_states(), [false; 5], "truncate to existing EOF");
        assert_eq!(m.read_inode(ino).unwrap().i_blocks, 5 * bs / u64::from(SECTOR));

        inode.fallocate(FALLOC_FL_KEEP_SIZE, 5 * bs, 5 * bs).unwrap();
        truncate(7 * bs).unwrap();
        assert_eq!(block_states(), [false, false, false, false, false, true, true, true, true, true]);
        assert_eq!(m.read_inode(ino).unwrap().size, 7 * bs);
    }
}
