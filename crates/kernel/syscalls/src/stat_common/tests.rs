use super::*;

fn rd_i64(b: &[u8], o: usize) -> i64 { i64::from_ne_bytes(b[o..o + 8].try_into().unwrap()) }
fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_ne_bytes(b[o..o + 8].try_into().unwrap()) }

fn sample(t: Timespec64) -> NewStat {
    NewStat {
        dev: 0x0803, ino: 42, nlink: 1, mode: 0o100_644, uid: 1000, gid: 1000,
        rdev: 0, size: 7, blksize: 4096, blocks: 8,
        atime: t, mtime: t, ctime: t,
    }
}

/// Timestamp offsets are identical on both arches (72/88/104) and each is a
/// SIGNED second followed by an UNSIGNED nanosecond — matching the userspace
/// `struct stat` in `crates/user/glibc/src/posix/stat.rs`, whose ABI golden
/// pins `st_mtime` at 88 on x86_64 AND aarch64. # C: O(1)
#[test]
fn timestamp_offsets_match_both_arch_layouts() {
    let t = Timespec64 { sec: 1_700_000_000, nsec: 123_456_789 };
    let mut x = [0u8; STAT_BYTES_X86_64 as usize];
    let mut a = [0u8; STAT_BYTES_AARCH64 as usize];
    write_new_stat_x86_64_bytes(&mut x, &sample(t));
    write_new_stat_aarch64_bytes(&mut a, &sample(t));
    for buf in [&x[..], &a[..]] {
        for off in [72usize, 88, 104] {
            assert_eq!(rd_i64(buf, off), 1_700_000_000, "sec @{off}");
            assert_eq!(rd_u64(buf, off + 8), 123_456_789, "nsec @{off}");
        }
    }
}

/// The silent-corruption case the split pair fixes: a PRE-1970 stamp.
/// The old encoder held ns as `u64` and split it with truncating division,
/// so `{-2, 500_000_000}` could only be expressed as a huge unsigned ns —
/// and a signed reading of it produced `st_*time_nsec = -500_000_000`, which
/// POSIX forbids (`tv_nsec` is `[0, 1e9)`). # C: O(1)
#[test]
fn pre_1970_stamp_keeps_a_nonnegative_nsec() {
    let t = Timespec64 { sec: -2, nsec: 500_000_000 };
    let mut x = [0u8; STAT_BYTES_X86_64 as usize];
    let mut a = [0u8; STAT_BYTES_AARCH64 as usize];
    write_new_stat_x86_64_bytes(&mut x, &sample(t));
    write_new_stat_aarch64_bytes(&mut a, &sample(t));
    for buf in [&x[..], &a[..]] {
        for off in [72usize, 88, 104] {
            assert_eq!(rd_i64(buf, off), -2, "st_*time must be signed @{off}");
            let nsec = rd_i64(buf, off + 8);
            assert!((0..1_000_000_000).contains(&nsec),
                "st_*time_nsec {nsec} outside [0,1e9) @{off}");
            assert_eq!(nsec, 500_000_000);
        }
    }
    // `i64::MIN` seconds — outside a 64-bit ns scalar entirely — still round
    // trips, because nothing multiplies by 1e9 any more.
    let t = Timespec64 { sec: i64::MIN, nsec: 999_999_999 };
    write_new_stat_x86_64_bytes(&mut x, &sample(t));
    assert_eq!(rd_i64(&x, 72), i64::MIN);
    assert_eq!(rd_u64(&x, 80), 999_999_999);
}

/// `Kstat` → `NewStat` carries the timestamps verbatim; nothing rescales.
/// # C: O(1)
#[test]
fn kstat_timestamps_pass_through_unscaled() {
    let t = Timespec64 { sec: -1_000_000, nsec: 1 };
    let st = vfs::Kstat {
        ino: 1, mode: 0o40_755, nlink: 2, uid: 0, gid: 0, rdev: 0,
        size: 0, blksize: 4096, blocks: 0,
        atime: t, mtime: Timespec64::ZERO, ctime: t, btime: None,
        dev: vfs::Devt::from_kdev(0), change_cookie: 0, dio_mem_align: 0, dio_offset_align: 0,
        atomic_write_unit_min: 0, atomic_write_unit_max: 0,
        atomic_write_segments_max: 0, atomic_write_unit_max_opt: 0,
        result_mask: 0, attributes: 0, attributes_mask: 0,
    };
    let out = new_stat_from_kstat(&st, 0x0803).unwrap();
    assert_eq!(out.atime, t);
    assert_eq!(out.mtime, Timespec64::ZERO);
    assert_eq!(out.ctime, t);
}

/// `write_new_stat_user` round-trips through the real `um::put_*` usercopy
/// against a live local buffer standing in for a validated caller range.
/// # C: O(1)
#[test]
fn write_new_stat_user_round_trips_through_a_valid_address() {
    let t = Timespec64 { sec: 5, nsec: 6 };
    let mut buf = [0u8; STAT_BYTES_X86_64 as usize];
    let addr = buf.as_mut_ptr() as u64;
    assert_eq!(write_new_stat_user(addr, &sample(t)), Ok(()));
    assert_eq!(rd_u64(&buf, 8), 42, "ino carried through the sink");
}

/// A copy-out sink error must propagate to the caller as `-EFAULT`, not be
/// swallowed — the defect this sticky-error flag closes. Address `0` fails
/// `access_ok` unconditionally, so every `um::put_*` call inside the sink
/// fails and the whole record must report an error, not a partial write.
/// # C: O(1)
#[test]
fn faulting_copy_out_propagates_efault() {
    let t = Timespec64 { sec: 5, nsec: 6 };
    let rv = write_new_stat_user(0, &sample(t));
    assert_eq!(rv, Err(crate::user_mem::EFAULT));
}

#[test]
fn ext4_subsecond_bits_survive_getattr_and_both_stat_layouts() {
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    use crate::statx_abi::{cp_statx, off, StatxPathInfo};

    const IMAGE: &[u8] = include_bytes!("../../../ext4/tests/mini.img");
    const SECTOR: u32 = 512;
    const MTIME: usize = 0x10;
    const MTIME_EXTRA: usize = 0x88;
    const EXPECTED_SECONDS: i64 = 0x3_0000_0000;
    const EXPECTED_NANOS: u32 = (1 << 30) - 1;
    let sectors = (IMAGE.len() / SECTOR as usize) as u32;
    let disk = MemDisk::<sync::TaskList>::new(SECTOR, u64::from(sectors));
    disk.submit_sync(&mut BlockRequest { op: BlockOp::Write, len_blocks: sectors,
        buffer: IMAGE.to_vec(), ..Default::default() }).unwrap();
    {
        let mount = ext4::Mount::open(disk.clone()).unwrap();
        let ino = mount.create_file(2, b"times", 0o644, 0, 0).unwrap();
        let (mut slot, _) = mount.read_inode_bytes(ino).unwrap();
        slot[MTIME..MTIME + 4].copy_from_slice(&0u32.to_le_bytes());
        slot[MTIME_EXTRA..MTIME_EXTRA + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        mount.write_inode_bytes(ino, &slot).unwrap();
    }
    let fs = ext4::rootfs::Ext4Mount::open(disk).unwrap();
    let node = fs.state().lookup_inode_any(b"/times").unwrap();
    let kstat = node.getattr(&vfs::idmap::Idmap::identity());
    assert_eq!((kstat.mtime.sec, kstat.mtime.nsec), (EXPECTED_SECONDS, EXPECTED_NANOS));
    let statx = cp_statx(&kstat, &StatxPathInfo::default(), vfs::getattr::STATX_MTIME);
    assert_eq!(rd_i64(&statx, off::MTIME), EXPECTED_SECONDS);
    assert_eq!(u32::from_ne_bytes(statx[off::MTIME + 8..off::MTIME + 12].try_into().unwrap()), EXPECTED_NANOS);

    let stat = new_stat_from_kstat(&kstat, 0).unwrap();
    let mut x86 = [0; STAT_BYTES_X86_64 as usize];
    let mut arm = [0; STAT_BYTES_AARCH64 as usize];
    write_new_stat_x86_64_bytes(&mut x86, &stat);
    write_new_stat_aarch64_bytes(&mut arm, &stat);
    for record in [&x86[..], &arm[..]] {
        assert_eq!(rd_i64(record, 88), EXPECTED_SECONDS);
        assert_eq!(rd_u64(record, 96), u64::from(EXPECTED_NANOS));
    }
}
