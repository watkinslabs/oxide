// Superblock feature predicates and checksum-seed selection.

use super::*;
use super::layout::COMPAT_SPARSE_SUPER2;

impl Superblock {
    /// Whether feature-specific superblock format selectors are understood.
    /// Mirrors `ext4_verify_csum_type` and `ext4_check_feature_compatibility`.
    /// # C: O(1)
    pub fn feature_encoding_supported(&self) -> bool {
        const EXT4_OS_HURD: u32 = 1;
        const EXT4_CRC32C_CHKSUM: u8 = 1;
        (!self.has_metadata_csum() || self.checksum_type == EXT4_CRC32C_CHKSUM)
            && (self.creator_os != EXT4_OS_HURD
                || self.feature_incompat & (INCOMPAT_64BIT | INCOMPAT_EA_INODE) == 0)
            && (self.feature_incompat & INCOMPAT_ENCRYPT == 0 || self.encryption_level == 0)
    }

    /// Linux `ext4_max_size`: extent logical-block range, further bounded by
    /// the legacy 32-bit `i_blocks` encoding when HUGE_FILE is absent. # C: O(1)
    pub fn max_file_size(&self) -> u64 {
        let blkbits = self.block_size.trailing_zeros();
        let upper = if self.has_huge_file() {
            i64::MAX as u64
        } else {
            (u64::from(u32::MAX) >> (blkbits - 9)) << blkbits
        };
        core::cmp::min(u64::from(u32::MAX) << blkbits, upper)
    }

    /// Maximum dense-file size representable by direct/indirect block pointers
    /// and the inode's `i_blocks` encoding. # C: O(1)
    pub fn bitmap_max_file_size(&self) -> u64 {
        const DIRECT_BLOCKS: u64 = 12;
        let bits = self.block_size.trailing_zeros();
        let ppb = 1u64 << (bits - 2);
        let mut upper = if self.has_huge_file() {
            (1u64 << 48) - 1
        } else {
            u64::from(u32::MAX) >> (bits - 9)
        };
        let square = ppb * ppb;
        let mut blocks = DIRECT_BLOCKS + ppb + square + square * ppb;
        let mut metadata = 1 + (1 + ppb) + (1 + ppb + square);
        if blocks + metadata > upper {
            blocks = upper;
            upper -= DIRECT_BLOCKS;
            metadata = 1;
            upper -= ppb;
            if upper < square {
                metadata += 1 + upper.div_ceil(ppb);
            } else {
                metadata += 1 + ppb;
                upper -= square;
                metadata += 1 + upper.div_ceil(ppb) + upper.div_ceil(square);
            }
            blocks -= metadata;
        }
        (blocks << bits).min(i64::MAX as u64)
    }

    /// Linux `ext4_get_stripe_size`: a valid mount option wins, otherwise the
    /// on-disk stripe width then stride supply the allocator hint. # C: O(1)
    pub fn stripe_size(&self, requested: u32) -> u32 {
        let valid = |value: u32| value != 0 && value <= self.blocks_per_group;
        let stripe = if valid(requested) { requested }
            else if valid(self.raid_stripe_width) { self.raid_stripe_width }
            else if valid(u32::from(self.raid_stride)) { u32::from(self.raid_stride) }
            else { 0 };
        if stripe <= 1 { 0 } else { stripe }
    }

    /// Emergency extent-metadata reserve: two percent of filesystem clusters,
    /// capped at 4096, and absent for indirect-only filesystems. # C: O(1)
    pub fn reserved_clusters(&self) -> u64 {
        if self.has_extents() {
            (self.blocks_count() / u64::from(self.cluster_ratio) / 50).min(4096)
        } else { 0 }
    }

    /// True iff this fs uses ext4 extents (vs ext2/3 indirect blocks). # C: O(1)
    pub fn has_extents(&self) -> bool { self.feature_incompat & INCOMPAT_EXTENTS != 0 }

    /// Total block count, including the 64-bit high half. # C: O(1)
    pub fn blocks_count(&self) -> u64 {
        u64::from(self.blocks_count_lo) | u64::from(self.blocks_count_hi) << 32
    }

    /// True iff the filesystem uses metadata CRC32C. # C: O(1)
    pub fn has_metadata_csum(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_METADATA_CSUM != 0
    }

    /// Inode checksum words occupy creator-specific fields. # C: O(1)
    pub(crate) fn has_inode_csum(&self) -> bool {
        self.linux_inode_layout && self.has_metadata_csum()
    }

    /// Location of primary and backup superblocks. # C: O(log group)
    pub(crate) fn group_has_super(&self, group: u32) -> bool {
        if group == 0 { return true; }
        if self.feature_compat & COMPAT_SPARSE_SUPER2 != 0 {
            return self.backup_bgs.contains(&group);
        }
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
        self.feature_ro_compat & RO_COMPAT_SPARSE_SUPER != 0
    }

    /// True iff reserved descriptor blocks are owned by the resize inode. # C: O(1)
    pub(crate) fn has_resize_inode(&self) -> bool {
        self.feature_compat & COMPAT_RESIZE_INODE != 0
    }

    /// True iff the two-entry sparse-super backup layout is enabled. # C: O(1)
    pub(crate) fn has_sparse_super2(&self) -> bool {
        self.feature_compat & COMPAT_SPARSE_SUPER2 != 0
    }

    /// True iff 48-bit or filesystem-block `i_blocks` encoding is enabled. # C: O(1)
    pub fn has_huge_file(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_HUGE_FILE != 0
    }

    /// True iff project-id quota and inheritance fields are meaningful. # C: O(1)
    pub fn has_project(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_PROJECT != 0
    }

    /// True iff hidden quota files are kernel-owned and mount-enabled. # C: O(1)
    pub fn has_quota(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_QUOTA != 0
    }

    /// Whether `ino` names one of the hidden quota files. # C: O(1)
    pub fn is_quota_inode(&self, ino: u32) -> bool {
        ino != 0 && (ino == self.usr_quota_inum || ino == self.grp_quota_inum
            || ino == self.prj_quota_inum)
    }

    /// True iff legacy GDT CRC16 is enabled. # C: O(1)
    pub fn has_gdt_csum(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_GDT_CSUM != 0
    }

    /// Canonical metadata CRC32C seed. # C: O(16)
    pub fn metadata_csum_seed(&self) -> u32 {
        if self.feature_incompat & INCOMPAT_CSUM_SEED != 0 { self.stored_csum_seed }
        else { crc::crc32c_update(0xffff_ffff, &self.uuid) }
    }
}
