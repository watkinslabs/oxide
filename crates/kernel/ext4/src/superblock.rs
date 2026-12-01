// ext4 superblock (on-disk `ext4_super_block` layout).
// Located at byte offset 1024 from start of the partition; 1024
// bytes total. Pure parser — caller hands a 1024-byte slice.

/// `s_magic` constant per `ext4.h`.
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;

/// Inode number of the filesystem root directory.
pub const EXT4_ROOT_INO: u32 = 2;

/// Superblock byte offset within the partition (per spec).
pub const SUPERBLOCK_OFFSET: u64 = 1024;

/// Superblock byte length.
pub const SUPERBLOCK_LEN: usize = 1024;

/// `s_feature_incompat` bits per `ext4.h`.
pub const INCOMPAT_FILETYPE: u32 = 0x0002;
pub const INCOMPAT_RECOVER:  u32 = 0x0004;
/// Filesystem image is an external journal device, not a mountable data fs.
pub const INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
pub const INCOMPAT_META_BG:   u32 = 0x0010;
pub const INCOMPAT_LARGEDIR:  u32 = 0x4000;
pub const INCOMPAT_EXTENTS:  u32 = 0x0040;
pub const INCOMPAT_64BIT:    u32 = 0x0080;
pub const INCOMPAT_FLEX_BG:  u32 = 0x0200;
/// Inline file and directory data lives in the inode and `system.data` ibody
/// xattr. The inline owner handles regular files, directories, and symlinks.
pub const INCOMPAT_INLINE_DATA: u32 = 0x8000;
/// Large xattr values are stored in dedicated hidden inodes.
pub const INCOMPAT_EA_INODE: u32 = 0x0400;
/// `s_feature_incompat` CSUM_SEED — `s_checksum_seed` overrides the UUID seed.
pub const INCOMPAT_CSUM_SEED: u32 = 0x2000;
/// Filename casefolding; the superblock also carries the Unicode encoding.
pub const INCOMPAT_CASEFOLD: u32 = 0x20000;
/// Inodes may carry fscrypt contexts and encrypted names/data.
pub const INCOMPAT_ENCRYPT: u32 = 0x10000;
/// Indexed directories are enabled on this filesystem.
pub const COMPAT_DIR_INDEX: u32 = 0x0020;
/// Inode numbers and the filesystem UUID remain stable across resize.
pub const COMPAT_STABLE_INODES: u32 = 0x0800;
pub(crate) const SB_OFF_FLAGS: usize = 0x160;
pub(crate) const SIGNED_HASH: u32 = 1;
pub(crate) const UNSIGNED_HASH: u32 = 2;
const COMPAT_SPARSE_SUPER2: u32 = 0x0200;
pub const COMPAT_HAS_JOURNAL: u32 = 0x0004;
/// Extended attributes may occupy inode bodies and external blocks.
pub const COMPAT_EXT_ATTR: u32 = 0x0008;
pub const COMPAT_FAST_COMMIT: u32 = 0x0400;
pub const COMPAT_ORPHAN_FILE: u32 = 0x1000;
/// `s_feature_ro_compat` METADATA_CSUM bit.
pub const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
pub const RO_COMPAT_GDT_CSUM:      u32 = 0x0010;
pub const RO_COMPAT_SPARSE_SUPER:  u32 = 0x0001;
pub const RO_COMPAT_LARGE_FILE:    u32 = 0x0002;
pub const RO_COMPAT_BTREE_DIR:     u32 = 0x0004;
pub const RO_COMPAT_HUGE_FILE:     u32 = 0x0008;
pub const RO_COMPAT_DIR_NLINK:     u32 = 0x0020;
pub const RO_COMPAT_EXTRA_ISIZE:   u32 = 0x0040;
pub const RO_COMPAT_QUOTA:         u32 = 0x0100;
/// Block-allocation bitmaps and group free counts are cluster-granular.
pub const RO_COMPAT_BIGALLOC:      u32 = 0x0200;
pub const RO_COMPAT_READONLY: u32 = 0x1000;
pub const RO_COMPAT_PROJECT:       u32 = 0x2000;
pub const RO_COMPAT_ORPHAN_PRESENT: u32 = 0x0001_0000;

/// INCOMPAT features this driver understands well enough to interpret the
/// on-disk layout. An INCOMPAT bit OUTSIDE this set (e.g. MMP) means the layout would be
/// misread → refuse the mount (Linux `EXT4_FEATURE_INCOMPAT_SUPP`).
pub const SUPPORTED_INCOMPAT: u32 =
    INCOMPAT_FILETYPE | INCOMPAT_RECOVER | INCOMPAT_META_BG | INCOMPAT_EXTENTS | INCOMPAT_64BIT
    | INCOMPAT_FLEX_BG | INCOMPAT_LARGEDIR | INCOMPAT_CSUM_SEED | INCOMPAT_CASEFOLD
    | INCOMPAT_INLINE_DATA | INCOMPAT_EA_INODE | INCOMPAT_ENCRYPT;

/// RO_COMPAT features this driver can safely WRITE. A bit outside this set
/// (for example VERITY) means the fs must not be written by us (Linux
/// `EXT4_FEATURE_RO_COMPAT_SUPP` → RO mount). We have no RO-mount path yet, so
/// an unknown RO_COMPAT bit refuses the mount rather than risk write corruption.
pub const SUPPORTED_RO_COMPAT: u32 =
    RO_COMPAT_METADATA_CSUM | RO_COMPAT_GDT_CSUM | RO_COMPAT_SPARSE_SUPER
    | RO_COMPAT_LARGE_FILE | RO_COMPAT_BTREE_DIR | RO_COMPAT_HUGE_FILE | RO_COMPAT_DIR_NLINK
    | RO_COMPAT_EXTRA_ISIZE | RO_COMPAT_QUOTA | RO_COMPAT_PROJECT
    | RO_COMPAT_METADATA_CSUM_SEED | RO_COMPAT_ORPHAN_PRESENT | RO_COMPAT_BIGALLOC;

/// Errors decoded from `parse`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SuperblockError {
    /// Slice was not 1024 bytes.
    BadLen,
    /// `s_magic` did not match `EXT4_SUPER_MAGIC`.
    BadMagic,
    /// `s_log_block_size` produced a block size out of range.
    BadBlockSize,
    /// The cluster size is smaller than a block or exceeds Linux's limit.
    BadClusterSize,
    /// Per-group block and cluster counts do not describe the same geometry.
    BadClusterGeometry,
    /// `s_inode_size` was outside [128, block_size].
    BadInodeSize,
    /// Group descriptors must fit in one filesystem block.
    BadDescriptorSize,
}

/// `s_uuid` byte offset in the superblock.
pub const SB_OFF_UUID:           usize = 0x68;
pub const SB_OFF_JOURNAL_UUID:   usize = 0xD0;
pub const SB_OFF_JOURNAL_INUM:   usize = 0xE0;
pub const SB_OFF_JOURNAL_DEV:    usize = 0xE4;
/// `s_volume_name` byte offset in the superblock; fixed 16-byte ext4 label.
pub const SB_OFF_VOLUME_NAME:    usize = 0x78;
/// `s_encrypt_pw_salt` byte offset; zero until initialized by fscrypt.
pub const SB_OFF_ENCRYPT_PW_SALT: usize = 0x258;
/// `EXT4_LABEL_MAX`: on-disk label bytes, not necessarily NUL-terminated.
pub const EXT4_LABEL_MAX:        usize = 16;
/// Hidden quota inode fields (`s_*_quota_inum`) per Linux `ext4_super_block`.
pub const SB_OFF_USR_QUOTA_INUM: usize = 0x240;
pub const SB_OFF_GRP_QUOTA_INUM: usize = 0x244;
pub const SB_OFF_PRJ_QUOTA_INUM: usize = 0x26C;
/// `s_checksum_seed` byte offset (when METADATA_CSUM_SEED feature on).
pub const SB_OFF_CHECKSUM_SEED:  usize = 0x270;
/// `s_encoding` / `s_encoding_flags` used when INCOMPAT_CASEFOLD is set.
pub const SB_OFF_ENCODING:       usize = 0x27C;
pub const SB_OFF_ENCODING_FLAGS: usize = 0x27E;
pub const SB_OFF_ORPHAN_FILE_INUM: usize = 0x280;
/// `s_kbytes_written` byte offset — lifetime kilobytes written to the volume.
pub const SB_OFF_KBYTES_WRITTEN: usize = 0x178;
/// `s_reserved_gdt_blocks` byte offset.
pub const SB_OFF_RESERVED_GDT_BLOCKS: usize = 0xCE;
/// `s_feature_ro_compat` METADATA_CSUM_SEED bit.
pub const RO_COMPAT_METADATA_CSUM_SEED: u32 = 0x0020_0000;

/// Parsed ext4 superblock fields used by both read + write paths.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Superblock {
    pub inodes_count:    u32,
    pub blocks_count_lo: u32,
    /// `s_blocks_count_hi` (0x150) — high 32 bits of the total block count on a
    /// 64bit fs (0 otherwise). Merged with `_lo` by [`Superblock::blocks_count`]
    /// so >2³²-block (>16 TiB) filesystems are not truncated.
    pub blocks_count_hi: u32,
    /// `s_r_blocks_count` (lo@0x08 + hi@0x154) — blocks reserved for the
    /// super-user. `statfs(2)` reports `f_bavail = f_bfree - r_blocks_count`
    /// (Linux `ext4_statfs`), so an unprivileged writer sees the space it may
    /// actually consume rather than the root-only reserve.
    pub r_blocks_count: u64,
    /// `s_first_ino` (0x54) — first non-reserved inode (11 on stock ext4). Drives
    /// where inode allocation may begin; read instead of hardcoded.
    pub first_ino: u32,
    /// `s_desc_size` (0xFE) — on-disk group-descriptor size for a 64bit fs (>=64,
    /// may exceed 64 on future layouts); 32 without 64bit. Read instead of derived.
    pub desc_size: u16,
    /// `s_first_meta_bg` (0x104) — first descriptor group using the META_BG
    /// placement. Zero is also the valid value for a filesystem whose first
    /// descriptor group is in the meta layout.
    pub first_meta_bg: u32,
    /// Groups containing the two sparse_super2 backups.
    backup_bgs: [u32; 2],
    /// Filesystem block size in bytes. Computed from
    /// `1024 << s_log_block_size`.
    pub block_size:      u32,
    /// Allocation cluster size in bytes. Equal to `block_size` without BIGALLOC.
    pub cluster_size:    u32,
    /// Number of filesystem blocks represented by one allocation-bitmap bit.
    pub cluster_ratio:   u32,
    pub blocks_per_group: u32,
    /// Allocation-bitmap bits per group (`s_clusters_per_group`).
    pub clusters_per_group: u32,
    pub inodes_per_group: u32,
    pub magic:           u16,
    pub mount_state:     u16,
    /// `s_errors` (0x3C) — the filesystem's persisted error policy.  This is
    /// a mount default, not just e2fsck metadata: Linux seeds `s_mount_opt`
    /// from it before applying explicit `errors=` mount options.
    pub errors:          u16,
    pub default_mount_opts: u32,
    pub feature_compat:   u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub inode_size:      u16,
    /// Minimum extra inode bytes required by the filesystem image.
    pub min_extra_isize: u16,
    /// Extra inode bytes preferred for newly allocated inodes.
    pub want_extra_isize: u16,
    /// `s_first_data_block`. 1 for 1 KiB-block FS (block 0 = boot
    /// sector pad), 0 otherwise. Drives group→physical-block math.
    pub first_data_block: u32,
    pub free_blocks_count: u64,
    pub free_inodes_count: u32,
    /// Inode of journal file (`s_journal_inum`). 0 ⇒ no journal.
    pub journal_inum: u32,
    /// UUID expected on an external journal superblock.
    pub journal_uuid: [u8; 16],
    /// Encoded block device number of the external journal, or zero.
    pub journal_dev: u32,
    /// 16-byte filesystem UUID (`s_uuid`). Used as the seed for
    /// metadata_csum computation when METADATA_CSUM_SEED is off.
    pub uuid: [u8; 16],
    /// `s_volume_name[16]` — ext4 filesystem label, zero-padded on disk.
    pub volume_name: [u8; EXT4_LABEL_MAX],
    /// Hidden quota file inode numbers. Linux treats these as quota files and
    /// rejects user flag/project-id mutation.
    pub usr_quota_inum: u32,
    pub grp_quota_inum: u32,
    pub prj_quota_inum: u32,
    /// Stored-seed override (when RO_COMPAT_METADATA_CSUM_SEED on).
    /// Otherwise zero; caller derives from `uuid` instead.
    pub stored_csum_seed: u32,
    /// ext4 casefold Unicode encoding selector (`s_encoding`).
    pub encoding: u16,
    /// ext4 casefold encoding flags (`s_encoding_flags`).
    pub encoding_flags: u16,
    pub orphan_file_inum: u32,
    /// `s_hash_seed[4]` (htree directory hash seed). Read as 4 le32
    /// words from offset 0xEC. All-zero ⇒ use the built-in default.
    pub hash_seed: [u32; 4],
    /// `s_def_hash_version` (offset 0xFC) — default htree hash algo.
    pub def_hash_version: u8,
    pub(crate) unsigned_dirhash: bool,
    linux_inode_layout: bool,
    /// `s_reserved_gdt_blocks`: resize_inode-reserved GDT blocks after each
    /// primary/backup descriptor table.
    pub reserved_gdt_blocks: u16,
    /// `s_kbytes_written` — kilobytes written to this volume over its whole
    /// life, across every mount, as of the last superblock update. What a
    /// wear-watching tool reads; the current mount's own writes are counted
    /// live and added to it.
    pub kbytes_written: u64,
}

/// Field offsets we mutate when persisting counter updates back to
/// the on-disk superblock. Exposed for `mount`'s writeback path.
pub const SB_OFF_FREE_BLOCKS_LO: usize = 0x0C;
pub const SB_OFF_BLOCKS_LO:      usize = 0x04;
pub const SB_OFF_FREE_INODES:    usize = 0x10;
/// `s_r_blocks_count_lo` (__le32 @0x08) — blocks reserved for the super-user.
/// `statfs` subtracts these from `f_bfree` to get `f_bavail`.
pub const SB_OFF_R_BLOCKS_LO:    usize = 0x08;
// The 64bit-feature high halves are three CONSECUTIVE __le32 at 0x150/0x154/
// 0x158 in `struct ext4_super_block`: s_blocks_count_hi, s_r_blocks_count_hi,
// s_free_blocks_count_hi — in that order.
pub const SB_OFF_BLOCKS_HI:      usize = 0x150;
pub const SB_OFF_R_BLOCKS_HI:    usize = 0x154;
pub const SB_OFF_FREE_BLOCKS_HI: usize = 0x158;
/// `EXT4_NAME_LEN` — longest directory-entry name, reported as statfs `f_namelen`.
pub const EXT4_NAME_LEN: u64 = 255;
/// On-disk `s_min_extra_isize` / `s_want_extra_isize` offsets.
pub const SB_OFF_MIN_EXTRA_ISIZE: usize = 0x15C;
pub const SB_OFF_WANT_EXTRA_ISIZE: usize = 0x15E;

/// Linux `uuid_to_fsid`: fold the 16-byte on-disk
/// `s_uuid` to the 64-bit `statfs` `f_fsid` by XOR-ing its two little-endian
/// halves. The result is stable across mounts, unlike `s_dev`. # C: O(1)
pub fn uuid_to_fsid(uuid: &[u8; 16]) -> u64 {
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&uuid[..8]);
    hi.copy_from_slice(&uuid[8..]);
    u64::from_le_bytes(lo) ^ u64::from_le_bytes(hi)
}
/// `s_last_orphan` (__le32 @0xE8): head of the on-disk orphan-inode list —
/// the most recently orphaned inode (deleted-but-open / O_TMPFILE awaiting a
/// name). Each listed inode chains to the previous head via its `i_dtime`
/// field (`NEXT_ORPHAN`). Linux `ext4_orphan_add`/`_del`/`_cleanup`.
pub const SB_OFF_LAST_ORPHAN:    usize = 0xE8;
/// `s_mtime` (__le32 @0x2C): last-mount wall-clock (secs since epoch).
pub const SB_OFF_MTIME:          usize = 0x2C;
/// `s_wtime` (__le32 @0x30): last-write (superblock touch) wall-clock (secs).
pub const SB_OFF_WTIME:          usize = 0x30;
/// `s_mkfs_time` (__le32 @0x108): filesystem creation wall-clock.
pub const SB_OFF_MKFS_TIME:      usize = 0x108;
/// `s_mnt_count` (__le16 @0x34): mounts since last fsck.
pub const SB_OFF_MNT_COUNT:      usize = 0x34;
/// `s_state` (__le16 @0x3A): filesystem state bitmask.
pub const SB_OFF_STATE:          usize = 0x3A;
/// `s_errors` (__le16 @0x3C): on-disk ext4 error policy.
pub const SB_OFF_ERRORS:         usize = 0x3C;
pub const SB_OFF_DEFAULT_MOUNT_OPTS: usize = 0x100;
pub const DEFM_BSDGROUPS: u32 = 0x0002;
/// On-disk default selecting the live `nouid32` mount policy.
pub const DEFM_UID16: u32 = 0x0010;
/// `s_feature_incompat` (__le32 @0x60): incompatible-feature bitmask.
pub const SB_OFF_FEATURE_COMPAT: usize = 0x5C;
pub const SB_OFF_FEATURE_INCOMPAT: usize = 0x60;
pub const SB_OFF_FEATURE_RO_COMPAT: usize = 0x64;

/// `s_state` EXT4_VALID_FS — set when the fs was cleanly unmounted. A rw mount
/// clears it (Linux `ext4_setup_super`); a clean unmount restores it. e2fsck
/// forces a check when it is clear.
pub const EXT4_VALID_FS: u16 = 0x0001;
/// `s_state` EXT4_ERROR_FS — set by the kernel on a detected fs error. Left
/// untouched by the mount-lifecycle writeback.
pub const EXT4_ERROR_FS: u16 = 0x0002;

/// Read a little-endian u16 / u32 / u64 at offset `o`. Caller
/// must ensure `buf.len() >= o + N`.
#[inline] fn rd_u16(buf: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([buf[o], buf[o+1]])
}
#[inline] fn rd_u32(buf: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([buf[o], buf[o+1], buf[o+2], buf[o+3]])
}

impl Superblock {
    /// Parse a 1024-byte superblock slice. Validates magic,
    /// block-size range, and inode-size range.
    /// # C: O(1)
    pub fn parse(buf: &[u8]) -> Result<Self, SuperblockError> {
        if buf.len() != SUPERBLOCK_LEN {
            return Err(SuperblockError::BadLen);
        }
        let magic = rd_u16(buf, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(SuperblockError::BadMagic);
        }
        let log_bs = rd_u32(buf, 0x18);
        // Linux supports log_bs in 0..=6 → block size 1KiB..64KiB.
        if log_bs > 6 {
            return Err(SuperblockError::BadBlockSize);
        }
        let block_size = 1024u32 << log_bs;
        let feature_ro_compat = rd_u32(buf, SB_OFF_FEATURE_RO_COMPAT);
        let log_cluster = rd_u32(buf, 0x1C);
        // Linux EXT4_MAX_CLUSTER_LOG_SIZE is 30 and the on-disk value is
        // relative to the 1 KiB minimum block size.
        if log_cluster > 20 || log_cluster < log_bs {
            return Err(SuperblockError::BadClusterSize);
        }
        let cluster_size = 1024u32.checked_shl(log_cluster)
            .ok_or(SuperblockError::BadClusterSize)?;
        let cluster_ratio = cluster_size / block_size;
        let blocks_per_group = rd_u32(buf, 0x20);
        let clusters_per_group = rd_u32(buf, 0x24);
        let bigalloc = feature_ro_compat & RO_COMPAT_BIGALLOC != 0;
        let group_geometry_matches = clusters_per_group.checked_mul(cluster_ratio)
            == Some(blocks_per_group);
        if (!bigalloc && cluster_ratio != 1)
            || clusters_per_group > block_size.saturating_mul(8)
            || !group_geometry_matches
            || (!bigalloc && blocks_per_group > block_size.saturating_mul(8))
        {
            return Err(SuperblockError::BadClusterGeometry);
        }
        let inode_size = rd_u16(buf, 0x58);
        // Pre-ext4 fs may set s_inode_size=0 meaning 128.
        let inode_size = if inode_size == 0 { 128 } else { inode_size };
        if inode_size < 128 || inode_size as u32 > block_size {
            return Err(SuperblockError::BadInodeSize);
        }
        let min_extra_isize = rd_u16(buf, SB_OFF_MIN_EXTRA_ISIZE);
        let want_extra_isize = rd_u16(buf, SB_OFF_WANT_EXTRA_ISIZE);
        let max_extra_isize = inode_size - 128;
        if feature_ro_compat & RO_COMPAT_EXTRA_ISIZE != 0
            && (min_extra_isize > max_extra_isize || want_extra_isize > max_extra_isize)
        {
            return Err(SuperblockError::BadInodeSize);
        }
        let free_blocks_lo = rd_u32(buf, SB_OFF_FREE_BLOCKS_LO) as u64;
        let free_blocks_hi = rd_u32(buf, SB_OFF_FREE_BLOCKS_HI) as u64;
        let is_64bit = (rd_u32(buf, 0x60) & INCOMPAT_64BIT) != 0;
        let first_ino = { let v = rd_u32(buf, 0x54); if v < 11 { 11 } else { v } };
        let desc_size = if is_64bit { let d = rd_u16(buf, 0xFE); if d < 64 { 64 } else { d } } else { 32 };
        if u32::from(desc_size) > block_size || !desc_size.is_power_of_two() {
            return Err(SuperblockError::BadDescriptorSize);
        }
        Ok(Superblock {
            inodes_count:      rd_u32(buf, 0x00),
            blocks_count_lo:   rd_u32(buf, SB_OFF_BLOCKS_LO),
            blocks_count_hi:   if is_64bit { rd_u32(buf, SB_OFF_BLOCKS_HI) } else { 0 },
            r_blocks_count:    (rd_u32(buf, SB_OFF_R_BLOCKS_LO) as u64)
                | if is_64bit { (rd_u32(buf, SB_OFF_R_BLOCKS_HI) as u64) << 32 } else { 0 },
            first_ino,
            desc_size,
            first_meta_bg: rd_u32(buf, 0x104),
            backup_bgs: [rd_u32(buf, 0x24c), rd_u32(buf, 0x250)],
            block_size,
            cluster_size,
            cluster_ratio,
            blocks_per_group,
            clusters_per_group,
            inodes_per_group:  rd_u32(buf, 0x28),
            magic,
            mount_state:       rd_u16(buf, SB_OFF_STATE),
            errors:            rd_u16(buf, SB_OFF_ERRORS),
            default_mount_opts: rd_u32(buf, SB_OFF_DEFAULT_MOUNT_OPTS),
            feature_compat:    rd_u32(buf, SB_OFF_FEATURE_COMPAT),
            feature_incompat:  rd_u32(buf, SB_OFF_FEATURE_INCOMPAT),
            feature_ro_compat,
            inode_size,
            min_extra_isize,
            want_extra_isize,
            first_data_block:  rd_u32(buf, 0x14),
            free_blocks_count: free_blocks_lo | (free_blocks_hi << 32),
            free_inodes_count: rd_u32(buf, SB_OFF_FREE_INODES),
            journal_inum:      rd_u32(buf, SB_OFF_JOURNAL_INUM),
            journal_uuid:      {
                let mut u = [0u8; 16];
                u.copy_from_slice(&buf[SB_OFF_JOURNAL_UUID..SB_OFF_JOURNAL_UUID + 16]);
                u
            },
            journal_dev:       rd_u32(buf, SB_OFF_JOURNAL_DEV),
            uuid:              {
                let mut u = [0u8; 16];
                u.copy_from_slice(&buf[SB_OFF_UUID..SB_OFF_UUID + 16]);
                u
            },
            volume_name:       {
                let mut v = [0u8; EXT4_LABEL_MAX];
                v.copy_from_slice(&buf[SB_OFF_VOLUME_NAME..SB_OFF_VOLUME_NAME + EXT4_LABEL_MAX]);
                v
            },
            usr_quota_inum:    rd_u32(buf, SB_OFF_USR_QUOTA_INUM),
            grp_quota_inum:    rd_u32(buf, SB_OFF_GRP_QUOTA_INUM),
            prj_quota_inum:    rd_u32(buf, SB_OFF_PRJ_QUOTA_INUM),
            stored_csum_seed:  rd_u32(buf, SB_OFF_CHECKSUM_SEED),
            encoding:          rd_u16(buf, SB_OFF_ENCODING),
            encoding_flags:    rd_u16(buf, SB_OFF_ENCODING_FLAGS),
            orphan_file_inum:  rd_u32(buf, SB_OFF_ORPHAN_FILE_INUM),
            hash_seed: [
                rd_u32(buf, 0xEC), rd_u32(buf, 0xF0),
                rd_u32(buf, 0xF4), rd_u32(buf, 0xF8),
            ],
            def_hash_version: buf[0xFC],
            linux_inode_layout: rd_u32(buf, 0x48) == 0,
            unsigned_dirhash: rd_u32(buf, SB_OFF_FLAGS) & (SIGNED_HASH | UNSIGNED_HASH) != SIGNED_HASH,
            reserved_gdt_blocks: rd_u16(buf, SB_OFF_RESERVED_GDT_BLOCKS),
            kbytes_written: {
                let mut v = [0u8; 8];
                v.copy_from_slice(&buf[SB_OFF_KBYTES_WRITTEN..SB_OFF_KBYTES_WRITTEN + 8]);
                u64::from_le_bytes(v)
            },
        })
    }

    /// True iff this fs uses ext4 extents (vs ext2/3 indirect blocks).
    /// # C: O(1)
    pub fn has_extents(&self) -> bool {
        (self.feature_incompat & INCOMPAT_EXTENTS) != 0
    }

    /// Total block count, merging `s_blocks_count_hi` (64bit fs). # C: O(1)
    pub fn blocks_count(&self) -> u64 {
        (self.blocks_count_lo as u64) | ((self.blocks_count_hi as u64) << 32)
    }

    /// True iff the FS was built with metadata_csum.
    /// # C: O(1)
    pub fn has_metadata_csum(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_METADATA_CSUM) != 0
    }

    /// Inode checksum words occupy creator-specific fields. # C: O(1)
    pub(crate) fn has_inode_csum(&self) -> bool {
        self.linux_inode_layout && self.has_metadata_csum()
    }

    /// Location of primary and backup superblocks (ext4_bg_has_super). # C: O(log group)
    pub(crate) fn group_has_super(&self, group: u32) -> bool {
        if group == 0 { return true; }
        if self.feature_compat & COMPAT_SPARSE_SUPER2 != 0 { return self.backup_bgs.contains(&group); }
        if group == 1 || !self.has_sparse_super() { return true; }
        if group % 2 == 0 { return false; }
        [3, 5, 7].into_iter().any(|base| {
            let mut n = group;
            while n % base == 0 { n /= base; }
            n == 1
        })
    }

    /// True iff sparse-super backup layout is enabled. # C: O(1)
    pub fn has_sparse_super(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_SPARSE_SUPER) != 0
    }

    /// `EXT4_FEATURE_RO_COMPAT_HUGE_FILE`: when set, `i_blocks` uses the 48-bit
    /// (`i_blocks_lo` + `l_i_blocks_high`) form and a per-inode `EXT4_HUGE_FILE_FL`
    /// may switch its unit from 512-byte sectors to fs-blocks. When CLEAR,
    /// `i_blocks` is 32-bit `i_blocks_lo` only and `0x74` is `l_i_reserved` (must
    /// NOT be merged in as high bits). # C: O(1)
    pub fn has_huge_file(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_HUGE_FILE) != 0
    }

    /// `EXT4_FEATURE_RO_COMPAT_PROJECT`: project-id quota/inheritance field is
    /// meaningful on this fs. # C: O(1)
    pub fn has_project(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_PROJECT) != 0
    }

    /// `EXT4_FEATURE_RO_COMPAT_QUOTA`: hidden quota files are kernel-owned and
    /// enabled at read-write mount time. # C: O(1)
    pub fn has_quota(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_QUOTA) != 0
    }

    /// Linux hidden quota-file identity from `s_usr_quota_inum`,
    /// `s_grp_quota_inum`, and `s_prj_quota_inum`. # C: O(1)
    pub fn is_quota_inode(&self, ino: u32) -> bool {
        ino != 0 && (ino == self.usr_quota_inum || ino == self.grp_quota_inum || ino == self.prj_quota_inum)
    }

    /// True iff GDT_CSUM (legacy CRC16) is on instead of CRC32C.
    /// # C: O(1)
    pub fn has_gdt_csum(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_GDT_CSUM) != 0
    }

    /// Compute the CRC32C seed used for metadata_csum. When the
    /// METADATA_CSUM_SEED feature is on, we trust the stored
    /// `s_checksum_seed`. Otherwise: seed = crc32c(0xFFFFFFFF, uuid).
    /// # C: O(16)
    pub fn metadata_csum_seed(&self) -> u32 {
        if (self.feature_ro_compat & RO_COMPAT_METADATA_CSUM_SEED) != 0 {
            self.stored_csum_seed
        } else {
            crc::crc32c_update(0xFFFF_FFFF, &self.uuid)
        }
    }
}

mod geometry;

#[cfg(test)]
#[path = "superblock/tests.rs"]
mod tests;
