    use alloc::vec;

    use super::*;

    /// Build a minimum-viable 1024-byte ext4 superblock with the
    /// fields we read populated to known values. Bytes outside
    /// our windows stay zero.
    fn make_sb(
        inodes_count: u32, blocks_count: u32, log_block_size: u32,
        bpg: u32, ipg: u32, magic: u16, incompat: u32, inode_size: u16,
    ) -> [u8; SUPERBLOCK_LEN] {
        let mut b = [0u8; SUPERBLOCK_LEN];
        b[0x00..0x04].copy_from_slice(&inodes_count.to_le_bytes());
        b[0x04..0x08].copy_from_slice(&blocks_count.to_le_bytes());
        b[0x18..0x1C].copy_from_slice(&log_block_size.to_le_bytes());
        b[0x1C..0x20].copy_from_slice(&log_block_size.to_le_bytes());
        b[0x20..0x24].copy_from_slice(&bpg.to_le_bytes());
        b[0x24..0x28].copy_from_slice(&bpg.to_le_bytes());
        b[0x28..0x2C].copy_from_slice(&ipg.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&magic.to_le_bytes());
        b[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
        b[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
        b[0x60..0x64].copy_from_slice(&incompat.to_le_bytes());
        b[0x58..0x5A].copy_from_slice(&inode_size.to_le_bytes());
        if incompat & INCOMPAT_64BIT != 0 {
            b[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
        }
        b
    }

    #[test]
    fn parse_canonical_4k_ext4() {
        // 4 KiB blocks (log=2), magic ok, INCOMPAT_EXTENTS set,
        // inode_size 256.
        let b = make_sb(
            1024, 8192, 2,
            8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        let sb = Superblock::parse(&b).expect("parse");
        assert_eq!(sb.magic,            EXT4_SUPER_MAGIC);
        assert_eq!(sb.block_size,       4096);
        assert_eq!(sb.inodes_count,     1024);
        assert_eq!(sb.blocks_count_lo,  8192);
        assert_eq!(sb.blocks_per_group, 8192);
        assert_eq!(sb.inodes_per_group, 1024);
        assert_eq!(sb.inode_size,       256);
        assert!(sb.has_extents());
        assert_eq!(sb.group_count(),    1);
    }

    #[test]
    fn parses_full_width_reserved_block_owners() {
        let mut b = make_sb(
            1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        b[SB_OFF_DEF_RESUID..SB_OFF_DEF_RESUID + 2]
            .copy_from_slice(&0x5678u16.to_le_bytes());
        b[SB_OFF_DEF_RESUID_HI..SB_OFF_DEF_RESUID_HI + 2]
            .copy_from_slice(&0x1234u16.to_le_bytes());
        b[SB_OFF_DEF_RESGID..SB_OFF_DEF_RESGID + 2]
            .copy_from_slice(&0xCDEFu16.to_le_bytes());
        b[SB_OFF_DEF_RESGID_HI..SB_OFF_DEF_RESGID_HI + 2]
            .copy_from_slice(&0x89ABu16.to_le_bytes());
        let sb = Superblock::parse(&b).unwrap();
        assert_eq!(sb.reserved_uid, 0x1234_5678);
        assert_eq!(sb.reserved_gid, 0x89AB_CDEF);
    }

    #[test]
    fn feature_specific_format_selectors_gate_admission() {
        let mut b = make_sb(
            1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        b[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .copy_from_slice(&RO_COMPAT_METADATA_CSUM.to_le_bytes());
        b[SB_OFF_CHECKSUM_TYPE] = 1;
        assert!(Superblock::parse(&b).unwrap().feature_encoding_supported());

        b[SB_OFF_CHECKSUM_TYPE] = 2;
        assert!(!Superblock::parse(&b).unwrap().feature_encoding_supported());
        b[SB_OFF_CHECKSUM_TYPE] = 1;
        b[SB_OFF_CREATOR_OS..SB_OFF_CREATOR_OS + 4].copy_from_slice(&1u32.to_le_bytes());
        b[SB_OFF_FEATURE_INCOMPAT..SB_OFF_FEATURE_INCOMPAT + 4]
            .copy_from_slice(&(INCOMPAT_EXTENTS | INCOMPAT_EA_INODE).to_le_bytes());
        assert!(!Superblock::parse(&b).unwrap().feature_encoding_supported());
        b[SB_OFF_CREATOR_OS..SB_OFF_CREATOR_OS + 4].fill(0);
        b[SB_OFF_FEATURE_INCOMPAT..SB_OFF_FEATURE_INCOMPAT + 4]
            .copy_from_slice(&(INCOMPAT_EXTENTS | INCOMPAT_ENCRYPT).to_le_bytes());
        b[SB_OFF_ENCRYPTION_LEVEL] = 1;
        assert!(!Superblock::parse(&b).unwrap().feature_encoding_supported());
    }

    #[test]
    fn max_file_size_tracks_huge_file_and_block_size() {
        let mut b = make_sb(
            1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        let sb = Superblock::parse(&b).unwrap();
        assert_eq!(sb.max_file_size(), 0x1_ffff_fff000);
        b[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .copy_from_slice(&RO_COMPAT_HUGE_FILE.to_le_bytes());
        assert_eq!(Superblock::parse(&b).unwrap().max_file_size(), 0xffff_ffff_000);
    }

    #[test]
    fn bitmap_max_file_size_tracks_pointer_tree_and_i_blocks() {
        let mut b = make_sb(
            1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC, 0, 256,
        );
        let sb = Superblock::parse(&b).unwrap();
        assert_eq!(sb.bitmap_max_file_size(), 0x1ff_7fdf_e000);
        b[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .copy_from_slice(&RO_COMPAT_HUGE_FILE.to_le_bytes());
        assert_eq!(Superblock::parse(&b).unwrap().bitmap_max_file_size(), 0x401_0040_c000);

        b[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes());
        b[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(Superblock::parse(&b).unwrap().bitmap_max_file_size(), 0x4_0404_3000);
    }

    #[test]
    fn stripe_selection_falls_back_through_disk_hints() {
        let mut b = make_sb(
            1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        b[SB_OFF_RAID_STRIDE..SB_OFF_RAID_STRIDE + 2].copy_from_slice(&8u16.to_le_bytes());
        b[SB_OFF_RAID_STRIPE_WIDTH..SB_OFF_RAID_STRIPE_WIDTH + 4]
            .copy_from_slice(&32u32.to_le_bytes());
        let sb = Superblock::parse(&b).unwrap();
        assert_eq!(sb.stripe_size(64), 64);
        assert_eq!(sb.stripe_size(9000), 32);
        b[SB_OFF_RAID_STRIPE_WIDTH..SB_OFF_RAID_STRIPE_WIDTH + 4]
            .copy_from_slice(&9000u32.to_le_bytes());
        assert_eq!(Superblock::parse(&b).unwrap().stripe_size(0), 8);
        b[SB_OFF_RAID_STRIDE..SB_OFF_RAID_STRIDE + 2].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(Superblock::parse(&b).unwrap().stripe_size(0), 0);
    }

    #[test]
    fn reserved_clusters_are_two_percent_capped_and_extent_only() {
        let b = make_sb(
            1024, 100_000, 2, 8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        assert_eq!(Superblock::parse(&b).unwrap().reserved_clusters(), 2000);
        let b = make_sb(
            1024, 1_000_000, 2, 8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        assert_eq!(Superblock::parse(&b).unwrap().reserved_clusters(), 4096);
        let mut b = make_sb(
            1024, 100_000, 2, 8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        b[0x1C..0x20].copy_from_slice(&4u32.to_le_bytes());
        b[0x24..0x28].copy_from_slice(&2048u32.to_le_bytes());
        b[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .copy_from_slice(&RO_COMPAT_BIGALLOC.to_le_bytes());
        assert_eq!(Superblock::parse(&b).unwrap().reserved_clusters(), 500);
        let b = make_sb(1024, 100_000, 2, 8192, 1024, EXT4_SUPER_MAGIC, 0, 256);
        assert_eq!(Superblock::parse(&b).unwrap().reserved_clusters(), 0);
    }

    #[test]
    fn indexed_directories_and_bigalloc_are_supported_writable_layouts() {
        assert_ne!(SUPPORTED_RO_COMPAT & RO_COMPAT_BTREE_DIR, 0);
        assert_ne!(SUPPORTED_RO_COMPAT & RO_COMPAT_BIGALLOC, 0);
    }

    #[test]
    fn large_directories_are_a_supported_incompat_layout() {
        assert_ne!(SUPPORTED_INCOMPAT & INCOMPAT_LARGEDIR, 0);
    }

    #[test]
    fn parses_hidden_quota_inode_numbers() {
        let mut b = make_sb(
            1024, 8192, 2,
            8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        b[SB_OFF_USR_QUOTA_INUM..SB_OFF_USR_QUOTA_INUM + 4].copy_from_slice(&12u32.to_le_bytes());
        b[SB_OFF_GRP_QUOTA_INUM..SB_OFF_GRP_QUOTA_INUM + 4].copy_from_slice(&13u32.to_le_bytes());
        b[SB_OFF_PRJ_QUOTA_INUM..SB_OFF_PRJ_QUOTA_INUM + 4].copy_from_slice(&14u32.to_le_bytes());
        let sb = Superblock::parse(&b).expect("parse");
        assert_eq!(sb.usr_quota_inum, 12);
        assert_eq!(sb.grp_quota_inum, 13);
        assert_eq!(sb.prj_quota_inum, 14);
        assert!(sb.is_quota_inode(12));
        assert!(sb.is_quota_inode(13));
        assert!(sb.is_quota_inode(14));
        assert!(!sb.is_quota_inode(0));
        assert!(!sb.is_quota_inode(15));
    }

    #[test]
    fn extra_inode_size_preferences_are_parsed_and_geometry_bounded() {
        let mut b = make_sb(
            1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256,
        );
        b[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .copy_from_slice(&RO_COMPAT_EXTRA_ISIZE.to_le_bytes());
        b[SB_OFF_MIN_EXTRA_ISIZE..SB_OFF_MIN_EXTRA_ISIZE + 2]
            .copy_from_slice(&48u16.to_le_bytes());
        b[SB_OFF_WANT_EXTRA_ISIZE..SB_OFF_WANT_EXTRA_ISIZE + 2]
            .copy_from_slice(&64u16.to_le_bytes());
        let sb = Superblock::parse(&b).expect("valid inode tail preferences");
        assert_eq!(sb.min_extra_isize, 48);
        assert_eq!(sb.want_extra_isize, 64);

        b[SB_OFF_WANT_EXTRA_ISIZE..SB_OFF_WANT_EXTRA_ISIZE + 2]
            .copy_from_slice(&130u16.to_le_bytes());
        assert_eq!(Superblock::parse(&b), Err(SuperblockError::BadInodeSize));
    }

    #[test]
    fn rejects_bad_len() {
        let short = [0u8; 100];
        assert_eq!(Superblock::parse(&short), Err(SuperblockError::BadLen));
        let long = [0u8; SUPERBLOCK_LEN + 1];
        assert_eq!(Superblock::parse(&long), Err(SuperblockError::BadLen));
    }

    #[test]
    fn rejects_bad_magic() {
        let b = make_sb(0, 0, 0, 0, 0, 0xDEAD, 0, 128);
        assert_eq!(Superblock::parse(&b), Err(SuperblockError::BadMagic));
    }

    #[test]
    fn rejects_huge_log_block_size() {
        let b = make_sb(0, 0, 99, 0, 0, EXT4_SUPER_MAGIC, 0, 128);
        assert_eq!(Superblock::parse(&b), Err(SuperblockError::BadBlockSize));
    }

    #[test]
    fn s_inode_size_zero_means_128() {
        let mut b = make_sb(0, 0, 0, 0, 0, EXT4_SUPER_MAGIC, 0, 512);
        b[0x4C..0x50].copy_from_slice(&0u32.to_le_bytes());
        b[0x54..0x58].copy_from_slice(&99u32.to_le_bytes());
        let sb = Superblock::parse(&b).expect("parse");
        assert_eq!(sb.inode_size, 128, "old revision uses fixed 128-byte inodes");
        assert_eq!(sb.first_ino, 11);
    }

    #[test]
    fn rejects_malformed_dynamic_inode_and_descriptor_geometry() {
        let mut b = make_sb(1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC,
                            INCOMPAT_EXTENTS, 256);
        b[0x54..0x58].copy_from_slice(&10u32.to_le_bytes());
        assert!(Superblock::parse(&b).is_err());

        b[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
        b[0x58..0x5A].copy_from_slice(&192u16.to_le_bytes());
        assert_eq!(Superblock::parse(&b), Err(SuperblockError::BadInodeSize));

        b[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
        b[0x60..0x64].copy_from_slice(&(INCOMPAT_EXTENTS | INCOMPAT_64BIT).to_le_bytes());
        b[0xFE..0x100].copy_from_slice(&32u16.to_le_bytes());
        assert_eq!(Superblock::parse(&b), Err(SuperblockError::BadDescriptorSize));

        b[0xFE..0x100].copy_from_slice(&2048u16.to_le_bytes());
        assert_eq!(Superblock::parse(&b), Err(SuperblockError::BadDescriptorSize));
    }

    #[test]
    fn rejects_invalid_default_directory_hash() {
        let mut b = make_sb(1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC,
                            INCOMPAT_EXTENTS, 256);
        b[0xFC] = 6;
        assert!(Superblock::parse(&b).is_err());
    }

    #[test]
    fn rejects_contradictory_filesystem_geometry() {
        let mut b = make_sb(2048, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC,
                            INCOMPAT_EXTENTS, 256);
        let sb = Superblock::parse(&b).unwrap();
        assert!(sb.validate_mount_geometry(0, 512).is_err(), "inode count must match group geometry");

        b[0x00..0x04].copy_from_slice(&1024u32.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&8192u32.to_le_bytes());
        let sb = Superblock::parse(&b).unwrap();
        assert!(sb.validate_mount_geometry(0, 512).is_err(), "first data block must precede the filesystem end");

        b[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
        b[SB_OFF_RESERVED_GDT_BLOCKS..SB_OFF_RESERVED_GDT_BLOCKS + 2]
            .copy_from_slice(&1025u16.to_le_bytes());
        let sb = Superblock::parse(&b).unwrap();
        assert!(sb.validate_mount_geometry(0, 512).is_err(), "reserved descriptor blocks are format-bounded");
    }

    #[test]
    fn declared_filesystem_must_fit_the_device() {
        let b = make_sb(1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC,
                        INCOMPAT_EXTENTS, 256);
        let sb = Superblock::parse(&b).unwrap();
        assert_eq!(sb.validate_mount_geometry(8192, 512),
                   Err(SuperblockError::BadFilesystemGeometry));
        assert_eq!(sb.validate_mount_geometry(65536, 512), Ok(()));
    }

    #[test]
    fn rejects_inode_size_below_128() {
        let b = make_sb(0, 0, 0, 0, 0, EXT4_SUPER_MAGIC, 0, 64);
        assert_eq!(Superblock::parse(&b), Err(SuperblockError::BadInodeSize));
    }

    #[test]
    fn group_count_handles_partial_last_group() {
        // 8200 blocks, bpg=8192 → 2 groups.
        let b = make_sb(0, 8200, 2, 8192, 0, EXT4_SUPER_MAGIC, 0, 128);
        let sb = Superblock::parse(&b).expect("parse");
        assert_eq!(sb.group_count(), 2);
    }

    #[test]
    fn parses_linux_bigalloc_cluster_geometry() {
        let mut b = make_sb(1024, 65536, 2, 32768, 1024,
            EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256);
        b[0x1C..0x20].copy_from_slice(&5u32.to_le_bytes());
        b[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
        b[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .copy_from_slice(&RO_COMPAT_BIGALLOC.to_le_bytes());
        let sb = Superblock::parse(&b).expect("bigalloc geometry");
        assert!(sb.has_bigalloc());
        assert_eq!(sb.cluster_size, 32768);
        assert_eq!(sb.cluster_ratio, 8);
        assert_eq!(sb.clusters_per_group, 4096);
        assert_eq!(sb.block_to_cluster(17), 2);
        assert_eq!(sb.cluster_to_block(2), 16);
        assert_eq!(sb.block_cluster_offset(17), 1);
        assert_eq!(sb.cluster_start_block(17), 16);
        assert_eq!(sb.blocks_to_clusters_ceil(17), 3);
        assert_eq!(sb.request_clusters(1, 8), Some(2));
        assert_eq!(sb.blocks_in_cluster_grant(1, 2), Some(15));
        assert_eq!(sb.request_clusters(8, 1), None);
        assert_eq!(sb.sectors_per_cluster(), 64);
        assert_eq!(sb.cluster_sectors_for_bytes(1), Some(64));
        assert_eq!(sb.cluster_sectors_for_bytes(32768), Some(64));
        assert_eq!(sb.cluster_sectors_for_bytes(32769), Some(128));
    }

    #[test]
    fn rejects_non_bigalloc_cluster_ratio() {
        let mut b = make_sb(1024, 65536, 2, 32768, 1024,
            EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256);
        b[0x1C..0x20].copy_from_slice(&5u32.to_le_bytes());
        b[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
        assert_eq!(Superblock::parse(&b), Err(SuperblockError::BadClusterGeometry));
    }

    #[test]
    fn bigalloc_identity_ratio_still_uses_cluster_semantics() {
        let mut b = make_sb(1024, 8192, 2, 8192, 1024,
            EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256);
        b[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .copy_from_slice(&RO_COMPAT_BIGALLOC.to_le_bytes());
        let sb = Superblock::parse(&b).expect("identity bigalloc geometry");
        assert!(sb.has_bigalloc());
        assert_eq!(sb.cluster_ratio, 1);
    }

    #[test]
    fn rejects_inconsistent_bigalloc_group_geometry() {
        let mut b = make_sb(1024, 65536, 2, 32768, 1024,
            EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, 256);
        b[0x1C..0x20].copy_from_slice(&5u32.to_le_bytes());
        b[0x24..0x28].copy_from_slice(&4095u32.to_le_bytes());
        b[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .copy_from_slice(&RO_COMPAT_BIGALLOC.to_le_bytes());
        assert_eq!(Superblock::parse(&b), Err(SuperblockError::BadClusterGeometry));
    }

    #[test]
    fn statfs_df_modes_sparse_super2_and_distributed_descriptors() {
        // 32 descriptors per 1KiB block. In each metagroup the first,
        // second and last groups carry descriptor copies even without a super.
        let mut b = make_sb(64 * 8, 64 * 128 + 1, 0, 128, 8, EXT4_SUPER_MAGIC, INCOMPAT_META_BG, 128);
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x5c..0x60].copy_from_slice(&COMPAT_SPARSE_SUPER2.to_le_bytes());
        b[0x24c..0x250].copy_from_slice(&5u32.to_le_bytes());
        b[0x250..0x254].copy_from_slice(&63u32.to_le_bytes());
        let sb = Superblock::parse(&b).unwrap();
        assert_eq!(sb.group_count(), 64);
        assert_eq!(sb.group_metadata_overhead(), 1 + 64 * 3 + 3 + 6);
    }

    #[test]
    fn superblock_copy_offsets_include_selected_primary_and_sparse_backups() {
        let mut b = make_sb(64 * 8, 64 * 128 + 1, 0, 128, 8,
                            EXT4_SUPER_MAGIC, INCOMPAT_META_BG, 128);
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x5c..0x60].copy_from_slice(&COMPAT_SPARSE_SUPER2.to_le_bytes());
        b[0x24c..0x250].copy_from_slice(&5u32.to_le_bytes());
        b[0x250..0x254].copy_from_slice(&63u32.to_le_bytes());
        let sb = Superblock::parse(&b).unwrap();
        let selected = 1_000 * 1024;
        assert_eq!(sb.superblock_copy_offsets(selected), vec![
            SUPERBLOCK_OFFSET,
            641 * 1024,
            selected,
            8_065 * 1024,
        ]);
    }

    #[test]
    fn group_count_zero_bpg_safe() {
        let b = make_sb(0, 100, 0, 0, 0, EXT4_SUPER_MAGIC, 0, 128);
        let sb = Superblock::parse(&b).expect("parse");
        assert_eq!(sb.group_count(), 0);
    }

    #[test]
    fn ext4_extents_flag_pinned() {
        assert_eq!(INCOMPAT_EXTENTS, 0x0040);
    }

    #[test]
    fn casefold_encoding_is_read_from_the_superblock() {
        let mut b = make_sb(1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC,
                            INCOMPAT_EXTENTS | INCOMPAT_CASEFOLD, 256);
        b[SB_OFF_ENCODING..SB_OFF_ENCODING + 2].copy_from_slice(&1u16.to_le_bytes());
        b[SB_OFF_ENCODING_FLAGS..SB_OFF_ENCODING_FLAGS + 2].copy_from_slice(&1u16.to_le_bytes());
        let sb = Superblock::parse(&b).expect("parse");
        assert_eq!(sb.encoding, 1);
        assert_eq!(sb.encoding_flags, 1);
        assert!(SUPPORTED_INCOMPAT & INCOMPAT_CASEFOLD != 0);
    }

    #[test]
    fn magic_pinned() {
        assert_eq!(EXT4_SUPER_MAGIC, 0xEF53);
    }

    /// The three 64bit-feature high halves are CONSECUTIVE __le32 at
    /// 0x150/0x154/0x158 in declaration order: s_blocks_count_hi,
    /// s_r_blocks_count_hi, s_free_blocks_count_hi. Swapping the blocks and
    /// free-blocks offsets is silent on a small filesystem (both halves are 0)
    /// and corrupts a >16 TiB one on the counter-writeback path.
    #[test]
    fn the_64bit_high_half_offsets_are_in_ext4_declaration_order() {
        assert_eq!(SB_OFF_BLOCKS_HI, 0x150);
        assert_eq!(SB_OFF_R_BLOCKS_HI, 0x154);
        assert_eq!(SB_OFF_FREE_BLOCKS_HI, 0x158);
        assert_eq!(SB_OFF_R_BLOCKS_LO, 0x08);
        assert_eq!(SB_OFF_FREE_BLOCKS_LO, 0x0C);
    }

    #[test]
    fn a_64bit_fs_merges_each_high_half_into_its_own_counter() {
        let mut b = make_sb(1024, 0x1111_1111, 2, 8192, 1024, EXT4_SUPER_MAGIC,
                            INCOMPAT_EXTENTS | INCOMPAT_64BIT, 256);
        b[0x08..0x0C].copy_from_slice(&0x2222_2222u32.to_le_bytes());   // s_r_blocks_count_lo
        b[0x0C..0x10].copy_from_slice(&0x3333_3333u32.to_le_bytes());   // s_free_blocks_count_lo
        b[0x150..0x154].copy_from_slice(&0xAAu32.to_le_bytes());        // s_blocks_count_hi
        b[0x154..0x158].copy_from_slice(&0xBBu32.to_le_bytes());        // s_r_blocks_count_hi
        b[0x158..0x15C].copy_from_slice(&0xCCu32.to_le_bytes());        // s_free_blocks_count_hi
        let sb = Superblock::parse(&b).expect("parse");
        assert_eq!(sb.blocks_count(),    0x0000_00AA_1111_1111);
        assert_eq!(sb.r_blocks_count,    0x0000_00BB_2222_2222);
        assert_eq!(sb.free_blocks_count, 0x0000_00CC_3333_3333);
    }

    /// Without INCOMPAT_64BIT the high halves are reserved and must be ignored,
    /// even when the on-disk bytes are non-zero.
    #[test]
    fn a_32bit_fs_ignores_the_high_halves() {
        let mut b = make_sb(1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC, 0, 256);
        b[0x08..0x0C].copy_from_slice(&512u32.to_le_bytes());
        b[0x150..0x15C].copy_from_slice(&[0xffu8; 12]);
        let sb = Superblock::parse(&b).expect("parse");
        assert_eq!(sb.blocks_count(), 8192);
        assert_eq!(sb.r_blocks_count, 512, "the low half is still read");
    }

    /// Linux `uuid_to_fsid`: XOR the two little-endian halves of `s_uuid`.
    /// statfs reports THIS as `f_fsid`, not the ephemeral `s_dev`.
    #[test]
    fn fsid_folds_the_uuid_the_way_linux_does() {
        let mut u = [0u8; 16];
        u[..8].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        u[8..].copy_from_slice(&0x1112_1314_1516_1718u64.to_le_bytes());
        assert_eq!(uuid_to_fsid(&u), 0x0102_0304_0506_0708 ^ 0x1112_1314_1516_1718);
        // An all-zero UUID folds to 0, and identical halves cancel — both are
        // the Linux answer, not a special case.
        assert_eq!(uuid_to_fsid(&[0u8; 16]), 0);
        let mut same = [0u8; 16];
        same[..8].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
        same[8..].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
        assert_eq!(uuid_to_fsid(&same), 0);
    }

    #[test]
    fn ext4_name_len_is_255() {
        assert_eq!(EXT4_NAME_LEN, 255);
    }

    #[test]
    fn the_uuid_is_parsed_from_its_on_disk_offset() {
        let mut b = make_sb(1024, 8192, 2, 8192, 1024, EXT4_SUPER_MAGIC, 0, 256);
        let want: [u8; 16] = core::array::from_fn(|i| (i as u8) + 1);
        b[SB_OFF_UUID..SB_OFF_UUID + 16].copy_from_slice(&want);
        let sb = Superblock::parse(&b).expect("parse");
        assert_eq!(sb.uuid, want);
        assert_ne!(uuid_to_fsid(&sb.uuid), 0);
    }
