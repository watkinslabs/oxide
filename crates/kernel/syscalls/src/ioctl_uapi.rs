pub(crate) const FIONREAD:  u64 = 0x541B;
#[allow(dead_code)]
pub(crate) const TIOCINQ:   u64 = FIONREAD;
#[allow(dead_code)]
pub(crate) const SIOCINQ:   u64 = FIONREAD;
pub(crate) const FIONBIO:   u64 = 0x5421;
pub(crate) const FIONCLEX:  u64 = 0x5450;
pub(crate) const FIOCLEX:   u64 = 0x5451;
pub(crate) const FIOASYNC:  u64 = 0x5452;
pub(crate) const FIOQSIZE:  u64 = 0x5460;
pub(crate) const FIBMAP:    u64 = 0x0000_0001;
pub(crate) const FIGETBSZ:  u64 = 0x0000_0002;
pub(crate) const FICLONE:   u64 = 0x4004_9409;
pub(crate) const FICLONERANGE: u64 = 0x4020_940D;
pub(crate) const FIDEDUPERANGE: u64 = 0xC018_9436;
pub(crate) const SIOCOUTQ:  u64 = 0x5411;
/// Socket `f_owner` controls.
pub(crate) const FIOSETOWN: u64 = 0x8901;
pub(crate) const SIOCSPGRP: u64 = 0x8902;
pub(crate) const FIOGETOWN: u64 = 0x8903;
pub(crate) const SIOCGPGRP: u64 = 0x8904;
pub(crate) const SIOCOUTQNSD: u64 = 0x894B;
pub(crate) const SIOCATMARK: u64 = 0x8905;
/// Linux `SIOCGSTAMP*` receive timestamp ioctls.
pub(crate) const SIOCGSTAMP_OLD: u64 = 0x8906;
pub(crate) const SIOCGSTAMPNS_OLD: u64 = 0x8907;
pub(crate) const SIOCGSTAMP_NEW: u64 = 0x8010_8906;
pub(crate) const SIOCGSTAMPNS_NEW: u64 = 0x8010_8907;
pub(crate) const SOCKET_TIMESTAMP_BYTES: u64 = 16;
pub(crate) const NSEC_PER_SECOND: u64 = 1_000_000_000;
#[allow(dead_code)]
pub(crate) const TIOCOUTQ:  u64 = SIOCOUTQ;
pub(crate) const BLKROGET:   u64 = 0x125E;
pub(crate) const BLKGETSIZE:   u64 = 0x1260;
pub(crate) const BLKSSZGET:    u64 = 0x1268;
pub(crate) const BLKDISCARD:   u64 = 0x1277;
pub(crate) const BLKDISCARDZEROES: u64 = 0x127C;
pub(crate) const BLKSECDISCARD: u64 = 0x127D;
pub(crate) const BLKZEROOUT:   u64 = 0x127F;
pub(crate) const BLKBSZGET:    u64 = 0x8008_1270;
pub(crate) const BLKGETSIZE64: u64 = 0x8008_1272;
pub(crate) const INT_BYTES: u64 = 4;
pub(crate) const LOFF_BYTES: u64 = 8;
pub(crate) const PAGE_BYTES: u64 = 4096;

pub(crate) const FSXATTR_BYTES: u64 = 28;
pub(crate) const FSUUID2_BYTES: u64 = 17;
pub(crate) const EXT4_LABEL_MAX: usize = 16;
pub(crate) const EXT4_LABEL_BYTES: u64 = 17;
pub(crate) const EXT4_FSUUID_HEADER_BYTES: u64 = 8;
pub(crate) const EXT4_FSUUID_BYTES: usize = 16;
pub(crate) const EXT4_TUNE_BYTES: u64 = 232;

/// Decode ext4's native-endian flexible `struct fsuuid` header. # C: O(1)
pub(crate) fn ext4_fsuuid_header(bytes: [u8; 8]) -> (u32, u32) {
    (u32::from_ne_bytes(bytes[..4].try_into().unwrap()),
     u32::from_ne_bytes(bytes[4..].try_into().unwrap()))
}

/// Linux GET accepts a size probe (`len == 0`) or at least one UUID and no flags. # C: O(1)
pub(crate) fn ext4_fsuuid_get_valid(len: u32, flags: u32) -> bool {
    len == 0 || (len >= EXT4_FSUUID_BYTES as u32 && flags == 0)
}

/// Linux SET requires exactly one UUID and no flags. # C: O(1)
pub(crate) fn ext4_fsuuid_set_valid(len: u32, flags: u32) -> bool {
    len == EXT4_FSUUID_BYTES as u32 && flags == 0
}

/// Decode ext4's fixed native-endian online-tuning record. # C: O(1)
pub(crate) fn ext4_tune_decode(b: &[u8; EXT4_TUNE_BYTES as usize]) -> vfs::Ext4TuneParams {
    let u16n = |o| u16::from_ne_bytes(b[o..o + 2].try_into().unwrap());
    let u32n = |o| u32::from_ne_bytes(b[o..o + 4].try_into().unwrap());
    let u64n = |o| u64::from_ne_bytes(b[o..o + 8].try_into().unwrap());
    let mut mount_opts = [0; 64]; mount_opts.copy_from_slice(&b[100..164]);
    vfs::Ext4TuneParams {
        set_flags: u32n(0), checkinterval: u32n(4), errors_behavior: u16n(8),
        mnt_count: u16n(10), max_mnt_count: u16n(12), raid_stride: u16n(14),
        last_check_time: u64n(16), reserved_blocks: u64n(24), blocks_count: u64n(32),
        default_mnt_opts: u32n(40), reserved_uid: u32n(44), reserved_gid: u32n(48),
        raid_stripe_width: u32n(52), encoding: u16n(56), encoding_flags: u16n(58),
        def_hash_alg: b[60], feature_compat: u32n(64), feature_incompat: u32n(68),
        feature_ro_compat: u32n(72), set_feature_compat_mask: u32n(76),
        set_feature_incompat_mask: u32n(80), set_feature_ro_compat_mask: u32n(84),
        clear_feature_compat_mask: u32n(88), clear_feature_incompat_mask: u32n(92),
        clear_feature_ro_compat_mask: u32n(96), mount_opts,
    }
}

/// Encode ext4's online-tuning record with every ABI padding byte zero. # C: O(1)
pub(crate) fn ext4_tune_encode(p: &vfs::Ext4TuneParams) -> [u8; EXT4_TUNE_BYTES as usize] {
    let mut b = [0; EXT4_TUNE_BYTES as usize];
    macro_rules! put { ($o:expr, $v:expr) => {{
        let bytes = $v.to_ne_bytes(); b[$o..$o + bytes.len()].copy_from_slice(&bytes);
    }} }
    put!(0, p.set_flags); put!(4, p.checkinterval); put!(8, p.errors_behavior);
    put!(10, p.mnt_count); put!(12, p.max_mnt_count); put!(14, p.raid_stride);
    put!(16, p.last_check_time); put!(24, p.reserved_blocks); put!(32, p.blocks_count);
    put!(40, p.default_mnt_opts); put!(44, p.reserved_uid); put!(48, p.reserved_gid);
    put!(52, p.raid_stripe_width); put!(56, p.encoding); put!(58, p.encoding_flags);
    b[60] = p.def_hash_alg; put!(64, p.feature_compat); put!(68, p.feature_incompat);
    put!(72, p.feature_ro_compat); put!(76, p.set_feature_compat_mask);
    put!(80, p.set_feature_incompat_mask); put!(84, p.set_feature_ro_compat_mask);
    put!(88, p.clear_feature_compat_mask); put!(92, p.clear_feature_incompat_mask);
    put!(96, p.clear_feature_ro_compat_mask); b[100..164].copy_from_slice(&p.mount_opts);
    b
}
pub(crate) const FILE_CLONE_RANGE_BYTES: u64 = 32;
pub(crate) const DEDUPE_RANGE_BYTES: u64 = 24;
pub(crate) const DEDUPE_INFO_BYTES: u64 = 32;
pub(crate) const DEDUPE_SRC_OFFSET: u64 = 0;
pub(crate) const DEDUPE_SRC_LENGTH: u64 = 8;
pub(crate) const DEDUPE_DEST_COUNT: u64 = 16;
pub(crate) const DEDUPE_RESERVED1: u64 = 18;
pub(crate) const DEDUPE_RESERVED2: u64 = 20;
pub(crate) const DEDUPE_INFO_DEST_FD: u64 = 0;
pub(crate) const DEDUPE_INFO_DEST_OFFSET: u64 = 8;
pub(crate) const DEDUPE_INFO_BYTES_DEDUPED: u64 = 16;
pub(crate) const DEDUPE_INFO_STATUS: u64 = 24;
pub(crate) const DEDUPE_INFO_RESERVED: u64 = 28;
pub(crate) const SPACE_RESV_BYTES: u64 = 48;
pub(crate) const SPACE_RESV_L_WHENCE: u64 = 2;
pub(crate) const SPACE_RESV_L_START: u64 = 8;
pub(crate) const SPACE_RESV_L_LEN: u64 = 16;

pub(crate) const FS_IOC_RESVSP: u64 = 0x4030_5828;
pub(crate) const FS_IOC_UNRESVSP: u64 = 0x4030_5829;
pub(crate) const FS_IOC_RESVSP64: u64 = 0x4030_582A;
pub(crate) const FS_IOC_UNRESVSP64: u64 = 0x4030_582B;
pub(crate) const FS_IOC_ZERO_RANGE: u64 = 0x4030_5839;
pub(crate) const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
pub(crate) const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
pub(crate) const FS_IOC_GETVERSION: u64 = 0x8008_7601;
pub(crate) const FS_IOC_SETVERSION: u64 = 0x4008_7602;
pub(crate) const EXT4_IOC_GETVERSION: u64 = 0x8008_6603;
pub(crate) const EXT4_IOC_SETVERSION: u64 = 0x4008_6604;
pub(crate) const EXT4_IOC_GROUP_EXTEND: u64 = 0x4008_6607;
pub(crate) const EXT4_IOC_GROUP_ADD: u64 = 0x4028_6608;
pub(crate) const EXT4_IOC_RESIZE_FS: u64 = 0x4008_6610;
pub(crate) const EXT4_IOC_SWAP_BOOT: u64 = 0x0000_6611;
pub(crate) const EXT4_IOC_PRECACHE_EXTENTS: u64 = 0x0000_6612;
pub(crate) const EXT4_IOC_CLEAR_ES_CACHE: u64 = 0x0000_6628;
pub(crate) const EXT4_IOC_GETSTATE: u64 = 0x4004_6629;
pub(crate) const EXT4_IOC_CHECKPOINT: u64 = 0x4004_662B;
pub(crate) const EXT4_IOC_SHUTDOWN: u64 = 0x8004_587D;
pub(crate) const EXT4_U32_BYTES: u64 = 4;
pub(crate) const EXT4_NEW_GROUP_BYTES: u64 = 40;

pub(crate) fn ext4_new_group_decode(bytes: &[u8; EXT4_NEW_GROUP_BYTES as usize])
    -> vfs::Ext4NewGroupInput
{
    let u16_at = |off: usize| u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap());
    let u32_at = |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
    let u64_at = |off: usize| u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
    vfs::Ext4NewGroupInput {
        group: u32_at(0), block_bitmap: u64_at(8), inode_bitmap: u64_at(16),
        inode_table: u64_at(24), blocks_count: u32_at(32), reserved_blocks: u16_at(36),
    }
}

pub(crate) const FS_IOC_ENABLE_VERITY: u64 = fsverity::ioctl::ENABLE_VERITY as u64;
pub(crate) const FS_IOC_MEASURE_VERITY: u64 = fsverity::ioctl::MEASURE_VERITY as u64;
pub(crate) const FS_IOC_READ_VERITY_METADATA: u64 = fsverity::ioctl::READ_VERITY_METADATA as u64;
pub(crate) const EXT4_IOC_GETFSUUID: u64 = 0x8008_662C;
pub(crate) const EXT4_IOC_SETFSUUID: u64 = 0x4008_662C;
pub(crate) const EXT4_IOC_GET_TUNE_SB_PARAM: u64 = 0x80E8_662D;
pub(crate) const EXT4_IOC_SET_TUNE_SB_PARAM: u64 = 0x40E8_662E;
pub(crate) const EXT4_IOC_MOVE_EXT: u64 = 0xC028_660F;
pub(crate) const FS_IOC_FSGETXATTR: u64 = 0x801C_581F;
pub(crate) const FS_IOC_FSSETXATTR: u64 = 0x401C_5820;
pub(crate) const FS_IOC_GETFSUUID: u64 = 0x8011_1500;
pub(crate) const FS_IOC_GETFSSYSFSPATH: u64 = 0x8081_1501;
pub(crate) const FS_IOC_GETFSLABEL: u64 = 0x8100_9431;
pub(crate) const FS_IOC_SETFSLABEL: u64 = 0x4100_9432;
pub(crate) const FS_IOC_GETFSMAP: u64 = 0xC0C0_583B;
pub(crate) const FITRIM: u64 = 0xC018_5879;
pub(crate) const VFAT_IOCTL_READDIR_BOTH: u64 = 0x8230_7201;
pub(crate) const VFAT_IOCTL_READDIR_SHORT: u64 = 0x8230_7202;
pub(crate) const FAT_IOCTL_GET_ATTRIBUTES: u64 = 0x8004_7210;
pub(crate) const FAT_IOCTL_SET_ATTRIBUTES: u64 = 0x4004_7211;
pub(crate) const FSTRIM_RANGE_BYTES: u64 = 24;
pub(crate) const FS_SYSFS_PATH_BYTES: u64 = 129;
pub(crate) const FS_SYSFS_PATH_NAME_BYTES: usize = 128;

pub(crate) const SEEK_SET: i16 = 0;
pub(crate) const SEEK_CUR: i16 = 1;
pub(crate) const SEEK_END: i16 = 2;
pub(crate) const REMAP_FILE_DEDUP: u32 = 1;
pub(crate) const REMAP_FILE_CAN_SHORTEN: u32 = 2;
pub(crate) const FILE_DEDUPE_RANGE_SAME: i32 = 0;
pub(crate) const FILE_DEDUPE_RANGE_DIFFERS: i32 = 1;

// `FS_*_FL` / `FS_XFLAG_*` and the fileattr flag masks are owned
// by `vfs::inode::flags` (the fileattr state they describe lives there); this
// module re-exports rather than re-declaring, so the two can never disagree.
// The consumer (`016_ioctl`) is kernel-gated, so a hosted build re-exports
// these without a user.
#[cfg_attr(not(target_os = "oxide-kernel"), allow(unused_imports))]
pub(crate) use vfs::inode::{
    FS_APPEND_FL, FS_CASEFOLD_FL, FS_DAX_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NODUMP_FL,
    FS_PROJINHERIT_FL, FS_SYNC_FL, FS_VERITY_FL,
    FS_XFLAG_APPEND, FS_XFLAG_CASEFOLD, FS_XFLAG_DAX,
    FS_XFLAG_IMMUTABLE, FS_XFLAG_NOATIME, FS_XFLAG_NODUMP,
    FS_XFLAG_PROJINHERIT, FS_XFLAG_RDONLY_MASK, FS_XFLAG_SYNC, FS_XFLAG_VERITY, FS_XFLAGS_MASK,
};
