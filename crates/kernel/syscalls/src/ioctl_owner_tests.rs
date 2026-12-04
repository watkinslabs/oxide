// Verified ioctl dispatch split: the generic VFS stage must never shadow a
// file's own handler, and an anon-inode fd is never treated as a filesystem
// file.

use super::*;
use vfs::FileType;

fn reg() -> IoctlFile { IoctlFile { ft: FileType::Regular, anon: false } }
/// epoll / eventfd / signalfd / io_uring: an anon inode wearing a type tag.
fn anon(ft: FileType) -> IoctlFile { IoctlFile { ft, anon: true } }

#[test]
fn fionread_on_a_regular_file_is_answered_by_the_generic_stage() {
    assert_eq!(ioctl_owner(FIONREAD, reg()), IoctlOwner::Vfs);
}

#[test]
fn fionread_on_an_anon_fd_falls_through_to_the_files_own_handler() {
    // The epoll inode is tagged CharDev and the io_uring / userfaultfd inodes
    // are tagged Regular; neither may be answered with `i_size - f_pos`.
    for ft in [FileType::Regular, FileType::CharDev] {
        assert_eq!(ioctl_owner(FIONREAD, anon(ft)), IoctlOwner::FileOps,
                   "an anon inode tagged {ft:?} has no file contents to measure");
    }
}

#[test]
fn fionread_on_sockets_pipes_and_ttys_falls_through() {
    for ft in [FileType::Socket, FileType::Fifo, FileType::CharDev, FileType::Directory] {
        assert_eq!(ioctl_owner(FIONREAD, IoctlFile { ft, anon: false }), IoctlOwner::FileOps,
                   "{ft:?} answers FIONREAD from its own queue accounting");
    }
}

#[test]
fn descriptor_state_commands_are_generic_for_every_file_including_anon_fds() {
    for req in [FIOCLEX, FIONCLEX, FIONBIO, FIOASYNC] {
        assert_eq!(ioctl_owner(req, reg()), IoctlOwner::Vfs);
        assert_eq!(ioctl_owner(req, anon(FileType::CharDev)), IoctlOwner::Vfs,
                   "close-on-exec and O_NONBLOCK are fd/description state, not file content");
    }
}

#[test]
fn fioqsize_is_owned_for_every_type_and_measures_only_some_of_them() {
    // Unlike FIONREAD, this command never reaches the file's own operations:
    // the generic stage answers ENOTTY itself for a shape it cannot measure.
    for f in [reg(), anon(FileType::Regular), IoctlFile { ft: FileType::Socket, anon: false },
              IoctlFile { ft: FileType::Directory, anon: false },
              IoctlFile { ft: FileType::Symlink, anon: false }] {
        assert_eq!(ioctl_owner(FIOQSIZE, f), IoctlOwner::Vfs, "{f:?}");
    }
    assert!(IoctlFile { ft: FileType::Directory, anon: false }.has_allocated_size());
    assert!(IoctlFile { ft: FileType::Symlink, anon: false }.has_allocated_size());
    assert!(reg().has_allocated_size());
    assert!(!anon(FileType::Regular).has_allocated_size(), "an anon inode has no allocation");
    assert!(!IoctlFile { ft: FileType::Socket, anon: false }.has_allocated_size());
    assert!(!IoctlFile { ft: FileType::CharDev, anon: false }.has_allocated_size());
}

#[test]
fn filesystem_attribute_commands_never_run_on_an_anon_fd() {
    for req in [FIGETBSZ, FS_IOC_GETFLAGS, FS_IOC_SETFLAGS, FS_IOC_FSGETXATTR,
                FS_IOC_FSSETXATTR, FS_IOC_GETFSUUID, FS_IOC_GETFSSYSFSPATH,
                FICLONE, FICLONERANGE, FIDEDUPERANGE] {
        assert_eq!(ioctl_owner(req, reg()), IoctlOwner::Vfs, "req {req:#x}");
        assert_eq!(ioctl_owner(req, anon(FileType::Regular)), IoctlOwner::FileOps,
                   "req {req:#x}: an anon inode has no superblock to answer for");
    }
}

#[test]
fn block_map_and_preallocate_need_a_real_regular_file() {
    for req in [FIBMAP, FS_IOC_RESVSP, FS_IOC_RESVSP64, FS_IOC_UNRESVSP,
                FS_IOC_UNRESVSP64, FS_IOC_ZERO_RANGE] {
        assert_eq!(ioctl_owner(req, reg()), IoctlOwner::Vfs, "req {req:#x}");
        assert_eq!(ioctl_owner(req, anon(FileType::Regular)), IoctlOwner::FileOps, "req {req:#x}");
        assert_eq!(ioctl_owner(req, IoctlFile { ft: FileType::CharDev, anon: false }),
                   IoctlOwner::FileOps, "req {req:#x}");
    }
}

#[test]
fn an_unlisted_command_always_belongs_to_the_file() {
    // A device/driver/anon-fd command the generic stage knows nothing about —
    // including the epoll busy-poll parameter ioctls.
    for req in [0x8008_8A02u64, 0x4008_8A01, 0x5401 /* TCGETS */, 0x0000_DEAD] {
        for f in [reg(), anon(FileType::CharDev), IoctlFile { ft: FileType::Socket, anon: false }] {
            assert_eq!(ioctl_owner(req, f), IoctlOwner::FileOps, "req {req:#x} {f:?}");
        }
    }
}

#[test]
fn ext4_fsuuid_is_file_owned_and_uses_the_linux_flexible_header_contract() {
    for req in [EXT4_IOC_GETFSUUID, EXT4_IOC_SETFSUUID] {
        assert_eq!(ioctl_owner(req, reg()), IoctlOwner::FileOps);
    }
    assert_eq!(EXT4_IOC_GETFSUUID, 0x8008_662C);
    assert_eq!(EXT4_IOC_SETFSUUID, 0x4008_662C);
    assert!(ext4_fsuuid_get_valid(0, 99), "the GET size probe ignores flags");
    assert!(ext4_fsuuid_get_valid(16, 0));
    assert!(ext4_fsuuid_get_valid(32, 0));
    assert!(!ext4_fsuuid_get_valid(15, 0));
    assert!(!ext4_fsuuid_get_valid(16, 1));
    assert!(ext4_fsuuid_set_valid(16, 0));
    assert!(!ext4_fsuuid_set_valid(17, 0));
    assert!(!ext4_fsuuid_set_valid(16, 1));
}

#[test]
fn ext4_tune_codec_pins_the_native_232_byte_abi() {
    assert_eq!(EXT4_IOC_GET_TUNE_SB_PARAM, 0x80E8_662D);
    assert_eq!(EXT4_IOC_SET_TUNE_SB_PARAM, 0x40E8_662E);
    for req in [EXT4_IOC_GET_TUNE_SB_PARAM, EXT4_IOC_SET_TUNE_SB_PARAM] {
        assert_eq!(ioctl_owner(req, reg()), IoctlOwner::FileOps);
    }
    let mut p = vfs::Ext4TuneParams::default();
    p.set_flags = 0x0003_ffff; p.last_check_time = 0x1122_3344_5566_7788;
    p.reserved_blocks = 0x8877_6655_4433_2211; p.def_hash_alg = 5;
    p.mount_opts[..8].copy_from_slice(b"acl,user");
    let encoded = ext4_tune_encode(&p);
    assert_eq!(encoded.len(), 232);
    assert_eq!(&encoded[164..], &[0; 68], "all declared ABI padding is zero");
    assert_eq!(ext4_tune_decode(&encoded), p);
}

#[test]
fn ext4_swap_boot_is_a_no_argument_file_owned_ioctl() {
    assert_eq!(EXT4_IOC_SWAP_BOOT, 0x0000_6611);
    assert_eq!(ioctl_owner(EXT4_IOC_SWAP_BOOT, reg()), IoctlOwner::FileOps);
}

#[test]
fn ext4_control_ioctls_are_file_owned_with_native_encodings() {
    for (cmd, expected) in [
        (EXT4_IOC_GROUP_EXTEND, 0x4008_6607),
        (EXT4_IOC_GROUP_ADD, 0x4028_6608),
        (EXT4_IOC_RESIZE_FS, 0x4008_6610),
        (EXT4_IOC_PRECACHE_EXTENTS, 0x0000_6612),
        (EXT4_IOC_CLEAR_ES_CACHE, 0x0000_6628),
        (EXT4_IOC_GETSTATE, 0x4004_6629),
        (EXT4_IOC_CHECKPOINT, 0x4004_662B),
        (EXT4_IOC_SHUTDOWN, 0x8004_587D),
    ] {
        assert_eq!(cmd, expected);
        assert_eq!(ioctl_owner(cmd, reg()), IoctlOwner::FileOps);
    }
}

#[test]
fn ext4_new_group_native_layout_keeps_64bit_block_addresses_and_padding() {
    let mut raw = [0u8; EXT4_NEW_GROUP_BYTES as usize];
    raw[0..4].copy_from_slice(&7u32.to_le_bytes());
    raw[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    raw[8..16].copy_from_slice(&0x1111_2222_3333_4444u64.to_le_bytes());
    raw[16..24].copy_from_slice(&0x5555_6666_7777_8888u64.to_le_bytes());
    raw[24..32].copy_from_slice(&0x9999_aaaa_bbbb_ccccu64.to_le_bytes());
    raw[32..36].copy_from_slice(&123u32.to_le_bytes());
    raw[36..38].copy_from_slice(&9u16.to_le_bytes());
    raw[38..40].copy_from_slice(&0xffffu16.to_le_bytes());
    assert_eq!(ext4_new_group_decode(&raw), vfs::Ext4NewGroupInput {
        group: 7, block_bitmap: 0x1111_2222_3333_4444,
        inode_bitmap: 0x5555_6666_7777_8888,
        inode_table: 0x9999_aaaa_bbbb_cccc, blocks_count: 123,
        reserved_blocks: 9,
    });
}

#[test]
fn fsverity_ioctls_are_file_owned_with_native_encodings() {
    for (cmd, expected) in [
        (FS_IOC_ENABLE_VERITY, 0x4080_6685),
        (FS_IOC_MEASURE_VERITY, 0xC004_6686),
        (FS_IOC_READ_VERITY_METADATA, 0xC028_6687),
    ] {
        assert_eq!(cmd, expected);
        assert_eq!(ioctl_owner(cmd, reg()), IoctlOwner::FileOps);
    }
}

#[test]
fn the_filesystem_ioctl_set_is_skipped_for_anon_fds_only() {
    assert!(fs_unlocked_ioctl_applies(reg()));
    assert!(fs_unlocked_ioctl_applies(IoctlFile { ft: FileType::Directory, anon: false }),
            "FITRIM and the label commands are issued on directory fds");
    assert!(fs_unlocked_ioctl_applies(IoctlFile { ft: FileType::BlockDev, anon: false }));
    assert!(!fs_unlocked_ioctl_applies(anon(FileType::CharDev)));
    assert!(!fs_unlocked_ioctl_applies(anon(FileType::Regular)));
}
