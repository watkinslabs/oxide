use alloc::vec::Vec;
use crate::gdt;
use crate::superblock::{SUPERBLOCK_LEN, SUPERBLOCK_OFFSET, Superblock};
use super::{gdt_block_byte_offset_for, gdt_byte_offset_for};
use super::super::{Mount, MountError, MountState};
use super::super::io::read_byte_range;

impl Mount {
    /// Open the filesystem on `dev`. Reads + parses the
    /// superblock + group descriptor table.
    /// # C: O(N_groups * desc_size + 1024)
    pub fn open(dev: alloc::sync::Arc<dyn block::BlockDevice>) -> Result<Self, MountError> {
        Self::open_with_orphan_cleanup(dev, true)
    }

    /// Open the filesystem, optionally deferring orphan cleanup to the caller.
    /// # C: O(N_groups * desc_size + 1024)
    pub(crate) fn open_with_orphan_cleanup(dev: alloc::sync::Arc<dyn block::BlockDevice>, cleanup_orphans: bool) -> Result<Self, MountError> {
        let behaviour = Self::behaviour_from_device(&*dev)?;
        Self::open_with_behaviour(dev, cleanup_orphans, behaviour, false)
    }

    /// Read the on-disk ext4 error policy which supplies the default behaviour
    /// for this mount.  Linux's `ext4_fill_super()` seeds `s_mount_opt` from
    /// `es->s_errors` before it parses an explicit `errors=` override.
    ///
    /// Kept as a small pre-parse helper because options such as `noload` must
    /// be parsed before the full open/journal-recovery phase.  The full open
    /// parses and validates the same superblock again as its normal first step.
    /// # C: O(1024-byte read)
    pub(crate) fn behaviour_from_device(dev: &dyn block::BlockDevice)
        -> Result<crate::mount_opts::Ext4Behaviour, MountError>
    {
        Self::mount_defaults(dev, None, SUPERBLOCK_OFFSET)
    }

    /// The ext3 mount type accepts journaled legacy feature sets. Validate
    /// these before any journal recovery or mount-time writes. # C: O(1) I/O
    pub(crate) fn mount_defaults(
        dev: &dyn block::BlockDevice, ext3_readonly: Option<bool>, superblock_offset: u64,
    )
        -> Result<crate::mount_opts::Ext4Behaviour, MountError>
    {
        use crate::superblock::{COMPAT_HAS_JOURNAL, INCOMPAT_FILETYPE, INCOMPAT_META_BG,
            INCOMPAT_RECOVER, RO_COMPAT_BTREE_DIR, RO_COMPAT_LARGE_FILE, RO_COMPAT_SPARSE_SUPER};
        let sb_bytes = read_byte_range(dev, superblock_offset, SUPERBLOCK_LEN)?;
        let sb = Superblock::parse(&sb_bytes)?;
        sb.validate_mount_geometry(dev.capacity_blocks(), dev.block_size())?;
        if let Some(readonly) = ext3_readonly {
            let incompat = INCOMPAT_FILETYPE | INCOMPAT_RECOVER | INCOMPAT_META_BG;
            let ro_compat = RO_COMPAT_SPARSE_SUPER | RO_COMPAT_LARGE_FILE | RO_COMPAT_BTREE_DIR;
            if sb.feature_compat & COMPAT_HAS_JOURNAL == 0 || sb.feature_incompat & !incompat != 0
                || (!readonly && sb.feature_ro_compat & !ro_compat != 0) {
                return Err(MountError::UnsupportedFeature);
            }
        }
        if sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE != 0
            && sb.orphan_file_inum == 0 {
            return Err(MountError::UnsupportedFeature);
        }
        if sb.feature_ro_compat & crate::superblock::RO_COMPAT_ORPHAN_PRESENT != 0
            && sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE == 0 {
            return Err(MountError::UnsupportedFeature);
        }
        let want_extra_isize = if sb.inode_size > crate::csum::EXT4_GOOD_OLD_INODE_SIZE as u16 {
            let mut wanted = crate::mount_opts::behaviour::DEFAULT_WANT_EXTRA_ISIZE;
            if sb.feature_ro_compat & crate::superblock::RO_COMPAT_EXTRA_ISIZE != 0 {
                wanted = wanted.max(u32::from(sb.min_extra_isize))
                    .max(u32::from(sb.want_extra_isize));
            }
            wanted
        } else { 0 };
        use crate::superblock::{DEFM_BSDGROUPS, DEFM_DEBUG, DEFM_DISCARD, DEFM_JMODE,
            DEFM_JMODE_DATA, DEFM_JMODE_ORDERED, DEFM_JMODE_WRITEBACK, DEFM_NOBARRIER,
            DEFM_NODELALLOC, DEFM_UID16};
        let data = match sb.default_mount_opts & DEFM_JMODE {
            DEFM_JMODE_DATA => crate::mount_opts::DataMode::Journal,
            DEFM_JMODE_ORDERED => crate::mount_opts::DataMode::Ordered,
            DEFM_JMODE_WRITEBACK => crate::mount_opts::DataMode::Writeback,
            _ => crate::mount_opts::DataMode::Ordered,
        };
        Ok(crate::mount_opts::Ext4Behaviour {
            debug: sb.default_mount_opts & DEFM_DEBUG != 0,
            grpid: sb.default_mount_opts & DEFM_BSDGROUPS != 0,
            no_uid32: sb.default_mount_opts & DEFM_UID16 != 0,
            data,
            barrier: sb.default_mount_opts & DEFM_NOBARRIER == 0,
            discard: sb.default_mount_opts & DEFM_DISCARD != 0,
            delalloc: ext3_readonly.is_none()
                && sb.default_mount_opts & DEFM_NODELALLOC == 0,
            journal_checksum: (sb.feature_ro_compat
                & crate::superblock::RO_COMPAT_METADATA_CSUM != 0).then_some(true),
            resuid: sb.reserved_uid,
            resgid: sb.reserved_gid,
            want_extra_isize,
            stripe: sb.stripe_size(0),
            ..crate::mount_opts::Ext4Behaviour::for_sb_errors(sb.errors)
        })
    }

    /// Open the filesystem with its behavioural options ALREADY decided.
    ///
    /// The options have to arrive before the open rather than after it: journal
    /// replay happens in here, and `noload`/`norecovery` is the option that
    /// says not to do it. An open that parsed its options afterwards had
    /// already replayed the log by the time it read the option asking it not
    /// to, which is why the option is passed in rather than looked up.
    /// # C: O(N_groups * desc_size + 1024)
    // Linux keeps the mount construction phase out of its caller's stack
    // frame; this path builds the complete per-mount state and journal view.
    #[inline(never)]
    pub(crate) fn open_with_behaviour(
        dev: alloc::sync::Arc<dyn block::BlockDevice>,
        cleanup_orphans: bool,
        behaviour: crate::mount_opts::Ext4Behaviour,
        read_only: bool,
    ) -> Result<Self, MountError> {
        let mut ctx = crate::Ext4MountOpts::default();
        ctx.behaviour = behaviour;
        ctx.behaviour_baseline = behaviour;
        Self::open_with_options(dev, cleanup_orphans, &mut ctx, read_only)
    }

    // Keep the failure boundary in the caller's frame. A non-inlined closure
    // here adds its frame to the already deep root-mount chain.
    #[inline(always)]
    fn initialize_after_mmp(
        &mut self, ctx: &mut crate::Ext4MountOpts,
        external_header: Option<(crate::jbd2::JournalSuperblock, Vec<u8>)>,
        persist_journal_dev: Option<u32>, behaviour: crate::mount_opts::Ext4Behaviour,
        read_only: bool, cleanup_orphans: bool,
    ) -> Result<(), MountError> {
        let mut revoke_available = false;
        let mut journal_header = external_header;
        if self.sb.journal_inum != 0 {
            // The advertised journal is a required metadata owner. Ignoring a
            // failed read/map here would omit its blocks from system_zones and
            // allow the allocator to hand journal storage to ordinary data.
            let journal = self.read_inode(self.sb.journal_inum)?;
            let runs = self.collect_inode_phys_extents(&journal)?;
            if self.sb.feature_compat & crate::superblock::COMPAT_HAS_JOURNAL != 0 {
                let bs = u64::from(self.sb.block_size);
                let inode_blocks = journal.size / bs;
                let journal_blocks = if behaviour.noload { inode_blocks } else {
                    let first = runs.iter().find(|run| run.logical == 0)
                        .ok_or(MountError::BadBlock)?;
                    let bytes = read_byte_range(&*self.dev, first.phys * bs, bs as usize)?;
                    let jsb = crate::jbd2::superblock::JournalSuperblock::parse(&bytes)
                        .map_err(crate::journal::map_journal_superblock_error)?;
                    jsb.validate_backing(self.sb.block_size, inode_blocks)
                        .map_err(crate::journal::map_journal_superblock_error)?;
                    revoke_available = jsb.block_type == 4;
                    let blocks = u64::from(jsb.maxlen);
                    journal_header = Some((jsb, bytes));
                    blocks
                };
                self.overhead_blocks += journal_blocks;
            }
            for run in runs {
                let end = run.phys.checked_add(u64::from(run.len))
                    .ok_or(MountError::BadBlock)?;
                super::super::validity::add_system_zone(
                    &mut self.system_zones, run.phys, end,
                )?;
            }
        }
        ctx.resolve_data_mode(
            journal_header.is_some(), revoke_available,
            self.sb.default_mount_opts & crate::superblock::DEFM_JMODE != 0,
        )
            .map_err(|_| MountError::UnsupportedFeature)?;
        {
            let mut opts = self.opts.lock();
            opts.behaviour = ctx.behaviour;
            opts.behaviour_baseline = ctx.behaviour_baseline;
        }
        self.journal_format = journal_header.map(|(header, bytes)| {
            crate::journal::JournalFormat::resolve(&header, &bytes, ctx.behaviour, &self.sb)
        }).transpose()?;
        if let Some(dev_t) = persist_journal_dev {
            persist_external_journal_dev(self, dev_t)?;
        }
        #[cfg(feature = "debug-mount")]
        self.debug_mount_state();
        let needs_recovery = self.sb.feature_incompat & crate::superblock::INCOMPAT_RECOVER != 0;
        match crate::mount_opts::recovery_action(behaviour.noload, read_only, needs_recovery) {
            Err(_) => return Err(MountError::UnsupportedFeature),
            Ok(crate::mount_opts::JournalRecovery::Replay) if needs_recovery => {
                if self.dev.is_read_only() { return Err(MountError::ReadOnly); }
                if self.journal_backing.device(&self.dev).is_some_and(|dev| dev.is_read_only()) {
                    return Err(MountError::ReadOnly);
                }
                if matches!(self.journal_backing, super::super::JournalBacking::None) {
                    return Err(MountError::UnsupportedFeature);
                }
                self.recover_journal()?;
            }
            Ok(_) => {}
        }
        if behaviour.prefetch_block_bitmaps { self.prefetch_block_bitmaps()?; }
        if !read_only && !behaviour.noload { self.configure_journal_format()?; }
        if cleanup_orphans { self.finish_orphan_recovery(read_only)?; }
        Ok(())
    }

    /// Admit options and initialize the canonical mount owners. # C: O(groups + recovery records)
    pub(crate) fn open_with_options(
        dev: alloc::sync::Arc<dyn block::BlockDevice>, cleanup_orphans: bool,
        ctx: &mut crate::Ext4MountOpts, read_only: bool,
    ) -> Result<Self, MountError> {
        let mut behaviour = ctx.behaviour;
        let superblock_offset = ctx.superblock_offset();
        let sb_bytes = read_byte_range(&*dev, superblock_offset, SUPERBLOCK_LEN)?;
        let sb = Superblock::parse(&sb_bytes)?;
        sb.validate_mount_geometry(dev.capacity_blocks(), dev.block_size())?;
        behaviour.stripe = sb.stripe_size(behaviour.stripe);
        ctx.behaviour.stripe = behaviour.stripe;
        let read_only = read_only || sb.feature_ro_compat & crate::superblock::RO_COMPAT_READONLY != 0;
        if !read_only && dev.is_read_only() { return Err(MountError::ReadOnly); }
        if behaviour.dax == crate::mount_opts::DaxMode::Always
            && (sb.feature_incompat & crate::superblock::INCOMPAT_INLINE_DATA != 0
                || sb.block_size as u64 != hal::PAGE_SIZE_BYTES
                || mappable_dax_region(&*dev).is_none())
        { return Err(MountError::UnsupportedFeature); }
        let max_extra_isize = u32::from(sb.inode_size)
            .saturating_sub(crate::csum::EXT4_GOOD_OLD_INODE_SIZE as u32);
        if behaviour.want_extra_isize > max_extra_isize {
            return Err(MountError::UnsupportedFeature);
        }
        // Feature gating (Linux EXT4_FEATURE_{INCOMPAT,RO_COMPAT}_SUPP): refuse a
        // fs whose INCOMPAT bits we don't implement (layout would be misread) or
        // whose RO_COMPAT bits we can't safely write (no RO-mount path yet).
        // Catches bigalloc/meta_bg/encrypt/… instead of silently misinterpreting
        // them; inline_data is admitted only because mount::inline owns its
        // regular-file, directory, and symlink layout.
        if (sb.feature_incompat & !crate::superblock::SUPPORTED_INCOMPAT) != 0
            || (!read_only && sb.feature_ro_compat & !crate::superblock::SUPPORTED_RO_COMPAT != 0)
            || !sb.feature_encoding_supported()
        {
            return Err(MountError::UnsupportedFeature);
        }
        // Linux permits BIGALLOC read-only inspection more broadly, but a
        // writable mount requires extent-format support and zero
        // s_first_data_block geometry.
        if !read_only && sb.has_bigalloc() && (!sb.has_extents() || sb.first_data_block != 0) {
            return Err(MountError::UnsupportedFeature);
        }
        // ext4 casefold stores a compact encoding selector in the
        // superblock. This tree ships the same UTF-8 table used by VFS; an
        // unknown selector cannot safely participate in folded lookup.
        if sb.feature_incompat & crate::superblock::INCOMPAT_CASEFOLD != 0
            && sb.encoding != 1
        {
            return Err(MountError::UnsupportedFeature);
        }
        // metadata_csum verify on mount: refuse a superblock whose stored
        // s_checksum does not match (Linux ext4_superblock_csum_verify → EFSBADCRC).
        // No-op without metadata_csum.
        if !crate::csum::verify_superblock_csum(&sb, &sb_bytes) {
            super::super::first_csum_failure(b"superblock", superblock_offset, 0);
            return Err(MountError::BadChecksum);
        }
        let external_journal = if behaviour.noload { None }
            else { resolve_external_journal(&sb, ctx, read_only)? };
        if sb.journal_inum != 0 && external_journal.is_some() {
            return Err(MountError::UnsupportedFeature);
        }
        let groups = sb.group_count() as usize;
        let dsize = gdt::desc_size_for(&sb) as usize;
        let gdt_byte_offset = gdt_byte_offset_for(&sb, superblock_offset);
        let gdt_len = groups * dsize;
        let gdt_buf = if sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0 {
            read_byte_range(&*dev, gdt_byte_offset, gdt_len)?
        } else {
            let bs = u64::from(sb.block_size);
            let blocks = (gdt_len as u64).div_ceil(bs);
            let mut packed = alloc::vec![0u8; gdt_len];
            for block in 0..blocks {
                let off = gdt_block_byte_offset_for(&sb, superblock_offset, block as u32);
                let bytes = read_byte_range(&*dev, off, bs as usize)?;
                let lo = (block * bs) as usize;
                let hi = core::cmp::min(lo + bs as usize, gdt_len);
                packed[lo..hi].copy_from_slice(&bytes[..hi - lo]);
            }
            packed
        };
        // Verify every group descriptor's bg_checksum (Linux
        // ext4_group_desc_csum_verify). A corrupt GDT slot is refused rather
        // than misinterpreted (wrong bitmap/inode-table blocks).
        if sb.has_metadata_csum() || sb.has_gdt_csum() {
            for n in 0..groups {
                let off = n * dsize;
                if off + dsize > gdt_buf.len()
                    || !crate::csum::verify_group_desc_csum(&sb, n as u32, &gdt_buf[off..off + dsize]) {
                    let desc_block = (off / sb.block_size as usize) as u32;
                    let desc_off = gdt_block_byte_offset_for(&sb, superblock_offset, desc_block);
                    super::super::first_csum_failure(b"group-desc", n as u64, desc_off);
                    return Err(MountError::BadChecksum);
                }
            }
        }
        let system_zones = super::super::validity::admit_system_zones(
            &sb, superblock_offset, &gdt_buf,
        )?;
        let state = MountState {
            gdt_len,
            running_buffers: None,
            data_flush_pending: false,
            running_forgets: super::RunningForgets::new(),
            pending_checkpoints: Vec::new(),
            journal_cursor: None,
            journal_used: 0,
            metadata_order: alloc::collections::BTreeSet::new(),
            metadata_ticket: 0,
            metadata_epoch: 0,
            metadata_buffers: alloc::collections::BTreeMap::new(),
            metadata_prefetches: alloc::collections::BTreeSet::new(),
            group_free_order: alloc::collections::BTreeMap::new(),
            group_free_order_index: alloc::collections::BTreeMap::new(),
            group_avg_fragment_order: alloc::collections::BTreeMap::new(),
            group_avg_fragment_index: alloc::collections::BTreeMap::new(),
            trimmed_groups: alloc::collections::BTreeSet::new(),
            group_prealloc: alloc::collections::BTreeMap::new(),
            stream_last_groups: alloc::collections::BTreeMap::new(),
            inode_prealloc: alloc::collections::BTreeMap::new(),
            xattr_block_cache: alloc::collections::BTreeMap::new(),
            ea_inode_cache: alloc::collections::BTreeMap::new(),
            batch: false,
            pending_frees: Default::default(),
            handles: super::super::JournalHandles::new(),
            sealing_handles: false,
            next_generation: 0,
            running_generation: 0,
            committed_generation: 0,
            barrier_generation: 0,
            inode_generations: alloc::collections::BTreeMap::new(),
        };
        let err = sync::Spinlock::new(crate::errstat::ErrRecord::parse(&sb_bytes));
        let overhead_blocks = sb.group_metadata_overhead();
        let (journal_backing, external_header, persist_journal_dev) = match external_journal {
            Some((claim, start, len, header, persist)) =>
                (super::super::JournalBacking::External { claim, start, len }, header, persist),
            None if !behaviour.noload && sb.journal_inum != 0 =>
                (super::super::JournalBacking::Internal, None, None),
            None => (super::super::JournalBacking::None, None, None),
        };
        let has_journal_feature = sb.feature_compat & crate::superblock::COMPAT_HAS_JOURNAL != 0;
        if (!has_journal_feature && !matches!(journal_backing, super::super::JournalBacking::None))
            || (has_journal_feature && !behaviour.noload
                && matches!(journal_backing, super::super::JournalBacking::None)) {
            return Err(MountError::UnsupportedFeature);
        }
        let wall_time_floor = [crate::superblock::SB_OFF_MTIME,
            crate::superblock::SB_OFF_WTIME, crate::superblock::SB_OFF_MKFS_TIME]
            .into_iter().map(|off| u32::from_le_bytes(sb_bytes[off..off + 4].try_into().unwrap()))
            .max().unwrap_or(0);
        let journal_aborted = alloc::sync::Arc::new(::core::sync::atomic::AtomicBool::new(false));
        let reserved_clusters = sb.reserved_clusters();
        let allocator_controls = super::super::controls::AllocatorControls::new(
            sb.cluster_ratio, behaviour.stripe, sb.group_count());
        let sb_update = super::super::sb_update::SuperblockUpdate::new();
        let log_controls = super::super::log_control::LogControls::new();
        let mmp = super::super::mmp::MmpOwner::new(
            dev.clone(), &sb, journal_aborted.clone());
        let tune = crate::mount::TuneState::new(&sb);
        let mut m = Self { overhead_blocks, dev, journal_backing, superblock_offset, self_ref: sync::Spinlock::new(alloc::sync::Weak::new()), sb, tune, wall_time_floor, journal_format: None, system_zones, state: sync::Spinlock::new(state), group_locks: sync::Spinlock::new(alloc::collections::BTreeMap::new()), quota_sb: sync::Spinlock::new(alloc::sync::Weak::new()), err,
                       orphan_lock: sched::live::Mutex::new(()),
                       background_active: sched::live::Mutex::new(if read_only { crate::mount::WritebackState::ReadOnly } else { crate::mount::WritebackState::Writable }), gdt_lock: sched::live::Mutex::new(()),
                       mmp,
                       #[cfg(not(target_os = "oxide-kernel"))]
                       faults: super::super::faults::HostedFaults::new(),
                       txn_owner: ::core::sync::atomic::AtomicU64::new(0),
                       txn_depth: ::core::sync::atomic::AtomicU32::new(0),
                       txn_wait: sched::live::WaitList::new(),
                       commit_owner: ::core::sync::atomic::AtomicU64::new(0),
                       quota_activation: sched::rwsem::RwSem::new(()),
                       claimed_blocks: ::core::sync::atomic::AtomicU64::new(0),
                       delayed_blocks: ::core::sync::atomic::AtomicU64::new(0),
                       sra_exceeded_retry_limit: ::core::sync::atomic::AtomicU64::new(0),
                       allocator_controls, sb_update, log_controls,
                       err_report_sec: ::core::sync::atomic::AtomicU32::new(24 * 60 * 60),
                       error_report_active: sched::live::Mutex::new(()),
                       error_report_generation: ::core::sync::atomic::AtomicU64::new(0),
                       reserved_clusters: ::core::sync::atomic::AtomicU64::new(reserved_clusters),
                       journal_aborted,
                       forced_shutdown: ::core::sync::atomic::AtomicBool::new(false),
                       ioctl_control: sched::live::Mutex::new(()),
                       resize_owner: core::sync::atomic::AtomicU64::new(0),
                       error_record_dirty: ::core::sync::atomic::AtomicBool::new(false),
                       batch_full: ::core::sync::atomic::AtomicBool::new(false),
                       batch_wait: sched::live::WaitList::new(),
                       opts: sync::Spinlock::new(crate::mount_opts::Ext4SbOpts {
                           behaviour, behaviour_baseline: ctx.behaviour_baseline,
                           ..Default::default() }),
                       #[cfg(not(target_os = "oxide-kernel"))]
                       test_cred: sync::Spinlock::new(None) };
        if !read_only {
            if let Err(error) = m.start_mmp() {
                let _ = m.stop_mmp(false);
                return Err(error);
            }
        }
        let opened = m.initialize_after_mmp(
            ctx, external_header, persist_journal_dev, behaviour, read_only, cleanup_orphans);
        if let Err(error) = opened {
            let _ = m.stop_mmp(true);
            return Err(error);
        }
        if let Err(error) = m.mmp_status() {
            let _ = m.stop_mmp(false);
            return Err(error);
        }
        Ok(m)
    }
}

/// Resolve and validate an external journal before the mount takes ownership.
/// The returned claim is the sole lifetime token retained by `Mount`.
fn resolve_external_journal(
    sb: &Superblock, ctx: &crate::Ext4MountOpts, read_only: bool,
) -> Result<Option<(block::registry::DeviceClaim, u64, u64,
                    Option<(crate::jbd2::JournalSuperblock, Vec<u8>)>, Option<u32>)>, MountError> {
    use crate::mount_opts::JournalTarget;
    use crate::superblock::{INCOMPAT_JOURNAL_DEV, SUPERBLOCK_LEN, SUPERBLOCK_OFFSET};

    let claim = match &ctx.journal_target {
        Some(JournalTarget::Dev(dev)) => block::registry::claim_target_dev(*dev),
        Some(JournalTarget::Path(path)) => block::registry::claim_target_spec(path.as_bytes()),
        None if sb.journal_dev != 0 => block::registry::claim_target_dev(sb.journal_dev),
        None => return Ok(None),
    }.ok_or(MountError::NotFound)?;
    let dev = claim.device();
    let persist = (ctx.journal_target.is_some() && !read_only && claim.dev_t() != sb.journal_dev)
        .then_some(claim.dev_t());
    if !read_only && dev.is_read_only() { return Err(MountError::ReadOnly); }
    if sb.block_size < dev.block_size() { return Err(MountError::UnsupportedFeature); }

    let raw = read_byte_range(&*dev, SUPERBLOCK_OFFSET, SUPERBLOCK_LEN)?;
    let journal_sb = Superblock::parse(&raw)?;
    if journal_sb.feature_incompat & INCOMPAT_JOURNAL_DEV == 0
        || journal_sb.uuid != sb.journal_uuid {
        return Err(MountError::UnsupportedFeature);
    }
    if !crate::csum::verify_superblock_csum(&journal_sb, &raw) {
        return Err(MountError::BadChecksum);
    }
    let start = SUPERBLOCK_OFFSET / u64::from(sb.block_size) + 1;
    let len = journal_sb.blocks_count();
    let end = start.checked_add(len).and_then(|blocks| blocks.checked_mul(u64::from(sb.block_size)))
        .ok_or(MountError::BlockIo)?;
    let capacity = dev.capacity_blocks().checked_mul(u64::from(dev.block_size()))
        .ok_or(MountError::BlockIo)?;
    if len == 0 || end > capacity { return Err(MountError::BlockIo); }
    let bytes = read_byte_range(&*dev, start * u64::from(sb.block_size), sb.block_size as usize)?;
    let header = crate::jbd2::JournalSuperblock::parse(&bytes)
        .map_err(crate::journal::map_journal_superblock_error)?;
    header.validate_backing(sb.block_size, len)
        .map_err(crate::journal::map_journal_superblock_error)?;
    let off = crate::jbd2::superblock::NR_USERS_OFFSET;
    let nr_users = u32::from_be_bytes(bytes[off..off + 4].try_into().unwrap());
    if nr_users != 1 { return Err(MountError::UnsupportedFeature); }
    Ok(Some((claim, start, len, Some((header, bytes)), persist)))
}

/// Persist a successful explicit external-journal override in the selected
/// filesystem superblock, matching ext4's post-load `s_journal_dev` update.
fn persist_external_journal_dev(mount: &mut Mount, dev_t: u32) -> Result<(), MountError> {
    use crate::superblock::{SB_OFF_JOURNAL_DEV, SUPERBLOCK_LEN};
    let mut bytes = read_byte_range(&*mount.dev, mount.superblock_offset(), SUPERBLOCK_LEN)?;
    bytes[SB_OFF_JOURNAL_DEV..SB_OFF_JOURNAL_DEV + 4].copy_from_slice(&dev_t.to_le_bytes());
    mount.sb.journal_dev = dev_t;
    crate::csum::stamp_superblock_csum(&mount.sb, &mut bytes);
    super::super::io_write_byte_range(&*mount.dev, mount.superblock_offset(), &bytes)
}

fn mappable_dax_region(dev: &dyn block::BlockDevice) -> Option<block::DaxRegion> {
    let region = dev.dax_region()?;
    let mapped_base = region.base_pa.checked_add(region.partition_offset)?;
    (region.size_bytes != 0 && mapped_base % hal::PAGE_SIZE_BYTES == 0).then_some(region)
}

#[cfg(test)]
#[path = "open/tests.rs"]
mod tests;
