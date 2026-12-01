//! The volume operations this surface is the only caller of, driven against a
//! real fixture volume.
//!
//! Each one is checked by READING IT BACK through the ordinary path, and the
//! ones that touch the medium are checked across a remount: a bit set only in
//! the mount's own copy of the inode looks identical to a bit written down,
//! until the next mount.

use crate::mode::S_IFREG;
use crate::test_image::{self, ROOT_INO};
use crate::volume::{NewInode, Volume};
use sectors::MemImage;
use syscall::errno::Errno;

const NOW: (u64, u32) = (1_800_000_000, 11);

fn spec(mode: u16) -> NewInode {
    NewInode { mode, uid: 0, gid: 0, rdev: 0, now: NOW }
}

/// A writable volume holding one empty regular file, and that file's number.
fn one_file() -> (Volume<MemImage>, u32) {
    let mut v = test_image::with_root().mount_rw().unwrap();
    let ino = v.create(ROOT_INO, b"f", &spec(S_IFREG | 0o644), None).unwrap();
    (v, ino)
}

/// The same volume remounted from the bytes the first mount wrote.
fn remount(v: Volume<MemImage>) -> Volume<MemImage> {
    let img = v.into_source();
    Volume::mount_with(img, crate::opts::Options::defaults(), true).unwrap()
}

// ---- pinning --------------------------------------------------------------

#[test]
fn a_file_starts_unpinned() {
    let (v, ino) = one_file();
    assert_eq!(v.is_pinned(ino), Ok(false));
}

#[test]
fn pinning_a_file_reads_back_as_pinned() {
    let (mut v, ino) = one_file();
    v.set_pinned(ino, true).unwrap();
    assert_eq!(v.is_pinned(ino), Ok(true));
}

/// The bit is on the MEDIUM, not in the mount: a pin that vanished at unmount
/// would let the cleaner move a file something outside still addresses.
#[test]
fn a_pin_survives_a_remount() {
    let (mut v, ino) = one_file();
    v.set_pinned(ino, true).unwrap();
    v.commit().unwrap();
    let v = remount(v);
    assert_eq!(v.is_pinned(ino), Ok(true));
}

#[test]
fn unpinning_reads_back_as_unpinned() {
    let (mut v, ino) = one_file();
    v.set_pinned(ino, true).unwrap();
    v.set_pinned(ino, false).unwrap();
    assert_eq!(v.is_pinned(ino), Ok(false));
}

/// The promise is about where the blocks ARE, and the ones already written
/// went wherever the log put them.
#[test]
fn pinning_a_file_that_already_holds_blocks_is_refused() {
    let (mut v, ino) = one_file();
    v.write_file(ino, 0, &[7u8; 8192]).unwrap();
    assert_eq!(v.set_pinned(ino, true), Err(Errno::Efbig));
    assert_eq!(v.is_pinned(ino), Ok(false));
}

/// A read-only mount refuses rather than pinning only in memory.
#[test]
fn pinning_on_a_read_only_mount_is_refused() {
    let mut v = test_image::with_root().mount().unwrap();
    assert_eq!(v.set_pinned(ROOT_INO, true), Err(Errno::Erofs));
}

// ---- the label ------------------------------------------------------------

#[test]
fn a_new_label_reads_back_and_survives_a_remount() {
    let (mut v, _) = one_file();
    v.set_label("oxide-data").unwrap();
    assert_eq!(v.label(), "oxide-data");
    v.commit().unwrap();
    let v = remount(v);
    assert_eq!(v.label(), "oxide-data");
}

/// The buffer a query hands back is the fixed size the command declares, with
/// the label at its head and a terminator after it.
#[test]
fn the_label_buffer_is_terminated_inside_the_declared_size() {
    let (mut v, _) = one_file();
    v.set_label("abc").unwrap();
    let b = v.label_buffer();
    assert_eq!(b.len(), crate::ioctl::uapi::FSLABEL_MAX as usize);
    assert_eq!(&b[..3], b"abc");
    assert_eq!(b[3], 0);
}

#[test]
fn a_label_longer_than_the_superblock_holds_is_refused() {
    let (mut v, _) = one_file();
    let long: alloc::string::String =
        core::iter::repeat('x').take(crate::uapi::SB_VOLUME_NAME_UNITS + 1).collect();
    assert_eq!(v.set_label(&long), Err(Errno::Einval));
}

// ---- the change counter ---------------------------------------------------

#[test]
fn the_change_counter_reads_back_and_survives_a_remount() {
    let (mut v, ino) = one_file();
    v.set_generation(ino, 0x1234_5678).unwrap();
    assert_eq!(v.read_inode(ino).unwrap().generation, 0x1234_5678);
    v.commit().unwrap();
    let v = remount(v);
    assert_eq!(v.read_inode(ino).unwrap().generation, 0x1234_5678);
}

// ---- the flag word --------------------------------------------------------

#[test]
fn the_flag_word_reads_back_and_survives_a_remount() {
    let (mut v, ino) = one_file();
    v.set_inode_flags(ino, crate::flags::F2FS_APPEND_FL).unwrap();
    assert_eq!(v.read_inode(ino).unwrap().flags, crate::flags::F2FS_APPEND_FL);
    v.commit().unwrap();
    let v = remount(v);
    assert_eq!(v.read_inode(ino).unwrap().flags, crate::flags::F2FS_APPEND_FL);
}

// ---- the codec pair -------------------------------------------------------

#[test]
fn the_codec_pair_reads_back_and_survives_a_remount() {
    let (mut v, ino) = one_file();
    v.set_compress_option(ino, 1, 4).unwrap();
    assert_eq!(v.compress_option(ino), Ok((1, 4)));
    v.commit().unwrap();
    let v = remount(v);
    assert_eq!(v.compress_option(ino), Ok((1, 4)));
}

/// The cluster size decides what every stored address means, so it cannot
/// change under blocks already written.
#[test]
fn changing_the_codec_under_existing_blocks_is_refused() {
    let (mut v, ino) = one_file();
    v.write_file(ino, 0, &[1u8; 8192]).unwrap();
    assert_eq!(v.set_compress_option(ino, 1, 4), Err(Errno::Efbig));
}

// ---- the feature word -----------------------------------------------------

/// Atomic writes are not recorded as a feature because every volume has them,
/// and a caller testing for them would otherwise never see one.
#[test]
fn the_reported_features_add_atomic_writes_to_the_stored_word() {
    let (v, _) = one_file();
    let stored = v.super_block().feature;
    assert_eq!(v.ioctl_features(), stored | crate::flags::FEATURE_ATOMIC_WRITE);
    assert_ne!(v.ioctl_features() & crate::flags::FEATURE_ATOMIC_WRITE, 0);
}

#[test]
fn precaching_walks_every_block_of_a_file() {
    let (mut v, ino) = one_file();
    let blocks = 5usize;
    v.write_file(ino, 0, &alloc::vec![9u8; blocks * crate::uapi::BLKSIZE]).unwrap();
    let inode = v.read_inode(ino).unwrap();
    assert_eq!(v.precache_extents(&inode, ino), Ok(blocks as u64));
}

#[test]
fn precaching_an_empty_file_walks_nothing() {
    let (v, ino) = one_file();
    let inode = v.read_inode(ino).unwrap();
    assert_eq!(v.precache_extents(&inode, ino), Ok(0));
}

// ---- trimming free space --------------------------------------------------

/// The granularity is raised to at least one block and reported back, because
/// a caller that asked for less got more.
#[test]
fn trimming_reports_the_granularity_it_actually_used() {
    let (mut v, _) = one_file();
    let (_, granularity) = v.trim_free_space(0, u64::MAX, 0).unwrap();
    assert_eq!(granularity, crate::uapi::BLKSIZE as u64);
    let (_, granularity) = v.trim_free_space(0, u64::MAX, 1 << 20).unwrap();
    assert_eq!(granularity, 1 << 20);
}

/// A whole-volume trim finds free segments; an empty range finds none. The
/// pair is the control: without it a function returning zero always would
/// pass the first half.
#[test]
fn a_whole_volume_trim_offers_space_and_an_empty_range_offers_none() {
    let (mut v, _) = one_file();
    let (whole, _) = v.trim_free_space(0, u64::MAX, 0).unwrap();
    assert!(whole > 0, "a fresh volume has free segments");
    let (empty, _) = v.trim_free_space(0, 0, 0).unwrap();
    assert_eq!(empty, 0);
}

/// A granularity larger than a segment leaves nothing to offer, which is the
/// answer a caller asking for huge runs must get rather than a silent
/// full-volume trim.
#[test]
fn a_granularity_larger_than_a_segment_offers_nothing() {
    let (mut v, _) = one_file();
    let per_seg = u64::from(crate::uapi::BLKS_PER_SEG) * crate::uapi::BLKSIZE as u64;
    let (offered, _) = v.trim_free_space(0, u64::MAX, per_seg + 1).unwrap();
    assert_eq!(offered, 0);
}
