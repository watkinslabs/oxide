use super::*;

/// A fresh multi-block fallocate is one allocator request.  With a stripe at
/// four filesystem blocks, ext4 prefers a four-block run whose physical start
/// is stripe-aligned, which proves the option reaches the bitmap allocator and
/// is not merely retained in the mount option tail.
#[test]
fn stripe_aligns_a_full_fallocate_run() {
    let m = mount(spy(false), "stripe=4");
    let mount = m.state().mount.clone();
    let ino = mount.create_file(ROOT_INO, b"stripe-run", 0o644, 0, 0).expect("create");
    let bs = mount.sb.block_size as u64;
    mount.fallocate_inode(ino, 0, 4 * bs, true).expect("fallocate");
    let runs = mount.extent_map(ino).expect("extent map");
    assert_eq!(runs.len(), 1, "the four requested blocks stay one extent");
    assert_eq!(runs[0].2, 4);
    assert_eq!(runs[0].1 % 4, 0, "physical run starts on the configured stripe");
    assert!(runs[0].3, "fallocate leaves the run unwritten");
}

#[test]
fn stripe_write_preserves_normalized_preallocation_and_append() {
    let dev = spy(false);
    let m = mount(dev.clone(), "stripe=4");
    let mount = m.state().mount.clone();
    let ino = mount.create_file(ROOT_INO, b"stripe-write", 0o644, 0, 0).expect("create");
    let bs = mount.sb.block_size as usize;
    mount.write_at(ino, 0, &vec![0x5a; 4 * bs]).expect("write");
    let runs = mount.extent_map(ino).expect("extent map");
    assert_eq!(runs.len(), 1, "the fresh write stays one extent");
    assert_eq!(runs[0].2, 4);
    assert!(!runs[0].3, "ordinary writes produce initialized extents");
    // Normalized requests may accept an unaligned free goal. Exact stripe
    // preference is covered above; this path must preserve its PA and data.
    let first = runs[0].1;
    mount.write_at(ino, (4 * bs) as u64, &vec![0xa5; 4 * bs]).expect("append");
    let runs = mount.extent_map(ino).expect("appended map");
    assert_eq!(runs.len(), 1);
    assert_eq!((runs[0].1, runs[0].2, runs[0].3), (first, 8, false));
    mount.commit_batch().expect("settle");
    let mut expected = vec![0x5a; 4 * bs];
    expected.extend_from_slice(&vec![0xa5; 4 * bs]);
    assert!(m.state().read_full_file(ino).is_some_and(|bytes| bytes == expected), "live bytes");
    let reopened = super::mount(dev, "stripe=4");
    assert!(reopened.state().read_full_file(reopened.state().mount.lookup_path(b"/stripe-write").expect("reopened path")).is_some_and(|bytes| bytes == expected), "independently reopened bytes");
}

// ── resuid= / resgid= ──────────────────────────────────────────────────────

/// Byte offset of `s_r_blocks_count_lo` in the image.
const R_BLOCKS_OFF: usize = 1024 + ext4::superblock::SB_OFF_R_BLOCKS_LO;

/// The same image with every free block reserved, so the reserve gate is the
/// only thing standing between a caller and an allocation.
fn all_reserved_dev() -> Arc<SpyDev> {
    let dev = spy(false);
    let mut sb = alloc::vec![0u8; SECTOR as usize * 4];
    let mut rd = BlockRequest {
        op: BlockOp::Read, start_block: 0, len_blocks: 4,
        buffer: core::mem::take(&mut sb), ..Default::default()
    };
    rd.buffer.resize(SECTOR as usize * 4, 0);
    dev.inner.submit_sync(&mut rd).expect("read sb");
    let mut image = rd.buffer;
    image[R_BLOCKS_OFF..R_BLOCKS_OFF + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut wr = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: 4,
        buffer: image, ..Default::default()
    };
    dev.inner.submit_sync(&mut wr).expect("write sb");
    dev
}

/// An unprivileged caller may not have the reserved blocks. Without the gate
/// the superblock's reserved count is a number nobody consults.
#[test]
fn an_unprivileged_caller_is_refused_the_reserved_blocks() {
    let m = mount(all_reserved_dev(), "");
    let mount = m.state().mount.clone();
    const UNPRIVILEGED: u32 = 1000;
    mount.set_alloc_cred_for_tests(UNPRIVILEGED, &[], false);
    assert_eq!(mount.alloc_block(0), Err(ext4::MountError::NoSpace));
}

/// The same filesystem serves root, whom the reserve is FOR — so the test
/// above measures the gate and not an image that had no free blocks.
#[test]
fn the_same_filesystem_still_serves_the_reserved_user() {
    let m = mount(all_reserved_dev(), "");
    let mount = m.state().mount.clone();
    const ROOT: u32 = 0;
    mount.set_alloc_cred_for_tests(ROOT, &[], false);
    mount.alloc_block(0).expect("root reaches the reserve");
}

/// `resuid=` moves the reserve to the named user, and away from root.
#[test]
fn resuid_moves_the_reserve_to_the_user_it_names() {
    let m = mount(all_reserved_dev(), "resuid=1000");
    let mount = m.state().mount.clone();
    mount.set_alloc_cred_for_tests(1000, &[], false);
    mount.alloc_block(0).expect("the named user reaches the reserve");

    let other = mount_all_reserved("resuid=1000");
    other.set_alloc_cred_for_tests(0, &[], false);
    assert_eq!(other.alloc_block(0), Err(ext4::MountError::NoSpace),
        "the reserve moved away from root");
}

/// `resgid=` admits a member of the named group.
#[test]
fn resgid_admits_a_member_of_the_group_it_names() {
    let member = mount_all_reserved("resgid=50");
    member.set_alloc_cred_for_tests(1000, &[10, 50], false);
    member.alloc_block(0).expect("a member reaches the reserve");

    let outsider = mount_all_reserved("resgid=50");
    outsider.set_alloc_cred_for_tests(1000, &[10, 51], false);
    assert_eq!(outsider.alloc_block(0), Err(ext4::MountError::NoSpace));
}

/// Metadata a caller cannot back out of reaches the reserve on its own
/// account, so a tree rewrite is never left half-built by a full disk.
#[test]
fn committed_metadata_reaches_the_reserve_without_a_credential() {
    let mount = mount_all_reserved("");
    mount.set_alloc_cred_for_tests(1000, &[], false);
    assert_eq!(mount.alloc_block(0), Err(ext4::MountError::NoSpace));
    mount.alloc_block_nofail(0).expect("committed metadata is not refused");
}

fn mount_all_reserved(data: &str) -> Arc<ext4::Mount> {
    mount(all_reserved_dev(), data).state().mount.clone()
}

