use alloc::string::String;
use alloc::sync::Arc;
use vfs::superblock::SB_RDONLY;

use super::RootfsState;
use super::sync_policy::sync_fs_needs_barrier;

/// `super_operations` for an ext4 mount (Linux `ext4_statfs`): live on-disk
/// block/inode accounting read from the per-mount `RootfsState`. Installed as
/// the SB's `s_op` by `FileSystem::super_ops`, replacing the generic
/// generic fill-super statfs snapshot (which reported only `f_type`/`f_bsize`).
pub struct Ext4SuperOps {
    st: Arc<RootfsState>,
}

impl Ext4SuperOps {
    pub fn new(st: Arc<RootfsState>) -> Self {
        Self { st }
    }

    /// Borrow the state owned by this mount. # C: O(1)
    pub(crate) fn state(&self) -> &Arc<RootfsState> { &self.st }
}

impl Drop for Ext4SuperOps {
    fn drop(&mut self) {
        // Direct mount owners may release the final handle without a VFS umount.
        self.st.shutdown();
    }
}

impl vfs::SuperOps for Ext4SuperOps {
    fn put_super(&self) { self.st.shutdown(); }

    fn power_freeze_capable(&self) -> bool { true }

    /// Linux `ext4_statfs`. `f_blocks` merges
    /// `s_blocks_count_hi` so a >16 TiB filesystem is not truncated to its low
    /// 32 bits; `f_bavail` subtracts `s_r_blocks_count` (the super-user reserve)
    /// from `f_bfree` and clamps at zero, so an unprivileged writer is told the
    /// space it may actually consume; `f_fsid` is the folded 16-byte on-disk
    /// UUID (`uuid_to_fsid`), the stable identity NFS and `df` key on, not the
    /// ephemeral `s_dev`.
    /// # C: O(1)
    fn statfs(&self) -> vfs::KResult<vfs::SbStatFs> {
        let m = &self.st.mount;
        let free_blocks = m.state_free_blocks();
        let reserved = m.sb.r_blocks_count;
        Ok(vfs::SbStatFs {
            f_type: crate::EXT4_SUPER_MAGIC as u64,
            f_bsize: m.sb.block_size,
            f_blocks: m.sb.blocks_count().saturating_sub(if m.behaviour().minix_df { 0 } else { m.overhead_blocks }),
            f_bfree: free_blocks,
            f_bavail: free_blocks.saturating_sub(reserved),
            f_files: m.sb.inodes_count as u64,
            f_ffree: m.state_free_inodes() as u64,
            f_fsid: crate::superblock::uuid_to_fsid(&m.sb.uuid),
            f_flags: 0,
            f_namelen: crate::superblock::EXT4_NAME_LEN,
            f_frsize: m.sb.block_size,
        })
    }

    /// Linux `ext4_drop_inode` → `generic_drop_inode`: evict as soon as the
    /// last reference goes if the inode has no remaining links. The generic
    /// default additionally requires `i_count == 0`, which `iput` has already
    /// established by the time it asks; keeping only the link test makes this
    /// the exact `!inode->i_nlink` predicate and is what turns the last close
    /// of an unlinked file into an eviction.
    /// # C: O(1)
    fn drop_inode(&self, inode: &vfs::Inode) -> bool { inode.nlink() == 0 }

    /// `s_export_op->fh_to_dentry` (Linux `ext4_fh_to_dentry` →
    /// `ext4_nfs_get_inode`): re-read the inode named by an
    /// `open_by_handle_at(2)` handle FROM DISK, so a handle outlives the inode
    /// cache instead of going stale the moment the last opener closed the file.
    ///
    /// The three ways it stays stale are the three Linux enforces: the number
    /// is outside the filesystem, its bit is clear in the inode bitmap (the
    /// slot is free — surfaced here as `i_links_count == 0`, which is what a
    /// freed slot carries), or the on-disk `i_generation` disagrees with the
    /// one the handle was minted against, meaning the number was reallocated to
    /// a different object.
    /// # C: O(1) inode read
    fn fh_to_dentry(&self, sb: &vfs::SuperBlock, ino: vfs::Ino, generation: u32)
        -> Option<vfs::InodeRef>
    {
        // A resident inode is the authoritative incarnation: return the SAME
        // `Arc` a path walk would, never a second parallel copy of one object.
        if let Some(i) = sb.ilookup(ino) {
            return if vfs::export::generation_matches(&i, generation) { Some(i) } else { None };
        }
        if !crate::rootfs::inode::is_ext4_ino(ino) { return None; }
        let raw_ino = crate::rootfs::inode::ext4_unwrap_ino(ino);
        if raw_ino == 0 || raw_ino > self.st.mount.sb.inodes_count { return None; }
        let raw = self.st.mount.read_inode(raw_ino).ok()?;
        // A freed slot keeps its old contents apart from the link count, so
        // `nlink == 0` is how a handle to a deleted file is told apart from one
        // to a live file. The root inode is exempt: it is reachable by
        // definition and some images leave its count unconventional.
        if raw.links_count == 0 && raw_ino != crate::superblock::EXT4_ROOT_INO { return None; }
        // Only the HANDLE's zero wildcards (the reconnect walk cannot know a
        // parent's incarnation). A zero in the on-disk slot is a real value and
        // must still be compared, or a handle minted against a versioned
        // incarnation would open whatever unversioned object took the number.
        if generation != vfs::export::GENERATION_ANY && raw.generation != generation { return None; }
        self.st.wrap_any_ino(raw_ino)
    }

    /// Linux `ext4_evict_inode`: an inode reaching here with no links is the
    /// unlinked-but-was-open (or never-named O_TMPFILE) case — truncate its
    /// data blocks, release its quota charge, and free the inode slot NOW that
    /// the last reference is gone. A still-linked inode is only cleared.
    /// # C: O(N_extents) when it frees, else O(1)
    fn evict_inode(&self, inode: &vfs::Inode) {
        if inode.nlink() == 0 {
            // Linux waits for inode writeback and removes every page-cache
            // page before ext4 truncates/frees the orphan.  Reversing these
            // operations lets a mapping that outlives `struct inode` write
            // stale bytes through a reused inode/block (observed as dconf's
            // `GVariant` payload replacing a Flatpak directory block).
            if let Some(data) = inode.private::<crate::rootfs::inode::Ext4FileData>() {
                data.frames.discard_for_eviction();
            }
            if let Some((st, ino)) = crate::rootfs::ext4_state_of(inode) { let _ = st.evict_orphan(ino); }
        }
        inode.set_state(vfs::inode::I_FREEING | vfs::inode::I_CLEAR, vfs::inode::I_DIRTY);
    }

    /// `s_op->sync_fs`. The `wait` argument selects how far this pass goes, and
    /// ignoring it — which is what this did — makes every whole-filesystem sync
    /// pay for the expensive half TWICE, because the sync path deliberately
    /// issues both passes.
    ///
    /// Either pass starts the journal commit: the point of the non-waiting pass
    /// is to get every filesystem's commit MOVING before any of them is waited
    /// on. Only the waiting pass takes the device barrier, because a barrier is
    /// a claim about writes that have already completed — issuing one on the
    /// pass that does not wait guarantees nothing and costs a full device flush
    /// per mount per `sync(2)`.
    /// # C: O(dirty) + one device flush when `wait`
    fn sync_fs(&self, wait: bool) -> vfs::KResult<()> {
        if self.st.mount.writeback_state() == crate::mount::WritebackState::ReadOnly { return Ok(()); }
        // sync(2)/syncfs(2): flush buffered file-data pages (Linux buffered
        // writes sit dirty in the page cache until writeback) before the
        // journal tx + device flush. fsync/msync flush per-inode; this is the
        // whole-fs pass.
        // Scoped to THIS mount: `syncfs(2)` syncs the filesystem containing the
        // fd, never a peer ext4 mount the caller did not name.
        let flush = if wait {
            crate::rootfs::framecache::flush_dirty(Some(&self.st.mount))
        } else {
            crate::rootfs::framecache::flush_dirty_nowait(Some(&self.st.mount))
        };
        flush.map_err(|_| vfs::VfsError::Eio)?;
        // Drain the running batched transaction (Linux `sync_fs` IS the
        // per-superblock durability point). `flush_pending_tx` is a no-op —
        // under cross-op batching the metadata sits in `MountState.shadow`
        // until `commit_batch`, so syncfs(2)/freeze must commit it here or
        // return success with metadata not yet on disk. This makes `sync_fs`
        // authoritative for EVERY ext4 mount (incl. non-root `/home`), not
        // just the root helper `commit_rootfs_journal`.
        if wait {
            self.st.mount.commit_batch().map_err(|_| vfs::VfsError::Eio)?;
        } else {
            self.st.mount.commit_batch_background().map_err(|_| vfs::VfsError::Eio)?;
        }
        if sync_fs_needs_barrier(wait, self.st.opts().behaviour.barrier) {
            self.st.mount.dev.flush().map_err(|_| vfs::VfsError::Eio)?;
        }
        Ok(())
    }

    fn freeze_fs(&self) -> vfs::KResult<()> {
        self.sync_fs(true)?;
        self.st.frozen.store(true, core::sync::atomic::Ordering::Release);
        Ok(())
    }

    fn thaw_fs(&self) -> vfs::KResult<()> {
        self.st.frozen.store(false, core::sync::atomic::Ordering::Release);
        Ok(())
    }

    fn remount_fs(&self, sb_flags: u64, data: &str) -> vfs::KResult<()> {
        use crate::mount::WritebackState::{Closed, ReadOnly, Writable};
        let Some(sb) = self.st.i_sb() else { return Ok(()); };
        let mount = &self.st.mount;
        let previous = self.st.opts();
        let mut next = alloc::boxed::Box::new(previous.clone());
        let quota_loaded = (0..vfs::MAXQUOTAS)
            .any(|slot| sb.s_dquot.is_enabled(vfs::QuotaType::from_slot(slot)));
        crate::mount_opts::configure(data, &self.st.quota_features(), &mut next, quota_loaded)?;
        if next.behaviour.noload != previous.behaviour.noload { return Err(vfs::VfsError::Einval); }
        // SAFETY: remount runs in sleepable process context after the VFS sync.
        let mut mode = unsafe { mount.background_active.lock() };
        if *mode == Closed { return Err(vfs::VfsError::Enodev); }
        let next_mode = if sb_flags & SB_RDONLY != 0 { ReadOnly } else { Writable };
        if *mode == ReadOnly && next_mode == Writable {
            mount.admit_writable_remount(sb.s_type.name() == "ext3")?;
            if mount.has_data_journal() { mount.configure_journal_checksum().map_err(|_| vfs::VfsError::Eio)?; }
        }
        mount.set_opts(*next);
        let update = || -> vfs::KResult<()> {
            if next_mode == ReadOnly {
                if *mode == Writable {
                    mount.release_all_inode_prealloc().map_err(|_| vfs::VfsError::Eio)?;
                    mount.release_all_group_prealloc().map_err(|_| vfs::VfsError::Eio)?;
                    vfs::quota_suspend_sysfiles(&sb)?;
                    mount.mark_state_clean().and_then(|_| mount.commit_batch()).map_err(|_| vfs::VfsError::Eio)?;
                }
            } else {
                self.st.enable_mount_quotas(&sb, true)?;
                if *mode == ReadOnly {
                    mount.mark_state_dirty().and_then(|_| mount.commit_batch()).map_err(|_| vfs::VfsError::Eio)?;
                    mount.begin_batch();
                }
            }
            Ok(())
        };
        if let Err(err) = update() { mount.set_opts(previous); return Err(err); }
        *mode = next_mode;
        Ok(())
    }

    fn quota_on(&self, sb: &vfs::SuperBlock, kind: vfs::QuotaType, format_id: u32, path: Option<&vfs::VfsPath>) -> vfs::KResult<()> {
        crate::quota::quota_on_ext4(&self.st, sb, kind, format_id, path)
    }

    fn quota_on_supported(&self, _sb: &vfs::SuperBlock, _kind: vfs::QuotaType) -> bool { true }

    fn quota_supported(&self) -> bool { true }

    fn quota_type_supported(&self, _kind: vfs::QuotaType) -> bool { true }

    fn quota_enable(&self, sb: &vfs::SuperBlock, kind: vfs::QuotaType) -> vfs::KResult<()> {
        if !sb.s_dquot.is_enabled(kind) || sb.s_dquot.info(kind).dqi_flags & vfs::DQF_SYS_FILE == 0 {
            return Err(vfs::VfsError::Esrch);
        }
        vfs::quota_enable_limits(sb, kind)
    }

    fn quota_enable_supported(&self, sb: &vfs::SuperBlock, kind: vfs::QuotaType) -> bool {
        sb.s_dquot.is_enabled(kind) && sb.s_dquot.info(kind).dqi_flags & vfs::DQF_SYS_FILE != 0
    }

    fn quota_disable(&self, sb: &vfs::SuperBlock, kind: vfs::QuotaType) -> vfs::KResult<()> {
        if !sb.s_dquot.is_enabled(kind) || sb.s_dquot.info(kind).dqi_flags & vfs::DQF_SYS_FILE == 0 {
            return Err(vfs::VfsError::Esrch);
        }
        vfs::quota_disable_limits(sb, kind)
    }

    fn quota_disable_supported(&self, sb: &vfs::SuperBlock, kind: vfs::QuotaType) -> bool {
        sb.s_dquot.is_enabled(kind) && sb.s_dquot.info(kind).dqi_flags & vfs::DQF_SYS_FILE != 0
    }

    fn quota_off(&self, sb: &vfs::SuperBlock, kind: vfs::QuotaType) -> vfs::KResult<()> {
        vfs::quota_off(sb, kind)
    }

    fn quota_sync_supported(&self, _sb: &vfs::SuperBlock, _kind: vfs::QuotaType) -> bool { true }
}

pub struct Ext4Mount {
    ops: Arc<Ext4SuperOps>,
    /// Device-node number in the block registry's userspace encoding.
    dev_t: Option<u64>,
}

impl Ext4Mount {
    pub fn open(dev: Arc<dyn block::BlockDevice>) -> block::types::KResult<Arc<Self>> {
        Self::open_with_dev(dev, None)
    }

    pub fn open_with_dev(
        dev: Arc<dyn block::BlockDevice>,
        dev_t: Option<u64>,
    ) -> block::types::KResult<Arc<Self>> {
        let st = RootfsState::open(dev)?;
        Self::finish_open(st, dev_t)
    }

    /// Shared VFS-facing post-open lifecycle. # C: O(1)
    fn finish_open(st: Arc<RootfsState>, dev_t: Option<u64>) -> block::types::KResult<Arc<Self>> {
        // ext4_setup_super: a rw mount marks the fs not-cleanly-unmounted +
        // bumps the mount count, so a crash before Drop is fsck-visible.
        // Best-effort — a marginal SB write must not fail an otherwise-good
        // mount (Linux logs and continues).
        if st.mount.writeback_state() == crate::mount::WritebackState::Writable {
            st.mount.mark_state_dirty().map_err(|_| block::types::BlockError::Eio)?;
        }
        let fs = Arc::new(Self { ops: Arc::new(Ext4SuperOps::new(st)), dev_t });
        // `commit=` is a promise about a filesystem nobody is syncing, so the
        // timer that keeps it is armed by the first mount rather than by boot.
        crate::commit_timer::arm();
        crate::commit_timer::register(&fs.state().mount);
        Ok(fs)
    }

    /// Open `dev` and apply the mount-data option string to it.
    ///
    /// The string is parsed BEFORE the filesystem is opened and
    /// consistency-checked before the superblock is published, so a rejected
    /// combination (`usrjquota=` without `jqfmt=`, `prjquota` on a filesystem
    /// without the project feature, …) fails the mount with the option error
    /// rather than half-mounting. An unknown non-quota option never fails the
    /// mount.
    ///
    /// Parsing first is not tidiness: the open replays the journal, and
    /// `noload`/`norecovery` is the option that says not to. It is parsed
    /// ONCE — the same context the open consumed is the one applied afterwards.
    /// # C: O(N_groups + len(data))
    pub fn open_with_data(
        dev: Arc<dyn block::BlockDevice>,
        dev_t: Option<u64>,
        data: &str,
    ) -> vfs::KResult<Arc<Self>> {
        Self::open_with_type(dev, dev_t, data, None)
    }

    /// Open through the ext4 or ext3 filesystem type. An ext3 request carries
    /// its read-only flag for checking the legacy feature masks. # C: O(N_groups)
    pub fn open_with_type(dev: Arc<dyn block::BlockDevice>, dev_t: Option<u64>, data: &str,
        ext3_readonly: Option<bool>) -> vfs::KResult<Arc<Self>>
    {
        let ctx = crate::mount_opts::parse_data(data, Default::default())?;
        Self::open_parsed(dev, dev_t, ctx, ext3_readonly, ext3_readonly.unwrap_or(false))
    }

    /// Validate this request's options before sharing an existing tree; apply
    /// them only while opening the first instance on this block device.
    /// # C: O(options + superblocks) plus filesystem I/O on first mount
    pub fn get_tree_bdev(ty: Arc<dyn vfs::FileSystemType>, dev: Arc<dyn block::BlockDevice>,
        dev_t: u64, source: String, data: &str, sb_flags: u64) -> vfs::KResult<Arc<vfs::SuperBlock>> {
        let ctx = crate::mount_opts::parse_data(data, Default::default())?;
        let ext3_readonly = (ty.name() == "ext3").then_some(sb_flags & SB_RDONLY != 0);
        let key = vfs::new_decode_dev(dev_t as u32);
        vfs::fs::get_tree_bdev(ty, key.into(), source, sb_flags, || {
            Ok((Self::open_parsed(dev, Some(dev_t), ctx, ext3_readonly, sb_flags & SB_RDONLY != 0)?, None))
        })
    }

    fn open_parsed(dev: Arc<dyn block::BlockDevice>, dev_t: Option<u64>,
        mut ctx: alloc::boxed::Box<crate::Ext4MountOpts>, ext3_readonly: Option<bool>, read_only: bool) -> vfs::KResult<Arc<Self>> {
        let defaults = crate::Mount::mount_defaults(&*dev, ext3_readonly)
            .map_err(|_| vfs::VfsError::Einval)?;
        if !ctx.errors_specified { ctx.behaviour.errors = defaults.errors; }
        let mount = crate::Mount::open_with_behaviour(dev, false, ctx.behaviour, read_only)
            .map_err(|err| match err {
                crate::MountError::ReadOnly => vfs::VfsError::Erofs,
                crate::MountError::BlockIo => vfs::VfsError::Eio,
                _ => vfs::VfsError::Einval,
            })?;
        let st = RootfsState::new(Arc::new(mount));
        st.apply_parsed_mount_opts(&mut ctx)?;
        Self::finish_open(st, dev_t).map_err(|_| vfs::VfsError::Eio)
    }

    pub fn state(&self) -> &Arc<RootfsState> {
        self.ops.state()
    }
}

impl vfs::fs::FileSystem for Ext4Mount {
    fn name(&self) -> &str { "ext4" }
    fn magic(&self) -> u64 { crate::EXT4_SUPER_MAGIC as u64 }
    fn fs_flags(&self) -> vfs::fs::FsFlags {
        vfs::fs::FsFlags::FS_REQUIRES_DEV | vfs::fs::FsFlags::FS_ALLOW_IDMAP
    }
    fn sb_flags(&self) -> u64 {
        if self.state().mount.behaviour().posix_acl { vfs::superblock::SB_POSIXACL } else { 0 }
    }
    fn dev_id(&self) -> Option<u64> { self.dev_t.map(|dev| u64::from(vfs::new_decode_dev(dev as u32))) }
    fn sysfs_name(&self) -> Option<String> {
        self.dev_t.and_then(|dt| block::registry::by_dev(dt as u32).map(|d| d.name.clone()))
    }
    fn block_size(&self) -> u32 { self.state().mount.sb.block_size }
    fn super_ops(&self) -> Option<Arc<dyn vfs::SuperOps>> {
        Some(self.ops.clone())
    }
    fn root(&self) -> Option<vfs::InodeRef> { self.state().wrap_any_ino(2) }
    fn set_sb(&self, sb: alloc::sync::Weak<vfs::SuperBlock>) -> vfs::KResult<()> {
        if self.state().mount.writeback_state() == crate::mount::WritebackState::ReadOnly {
            if let Some(sb) = sb.upgrade() { sb.set_s_flags(SB_RDONLY, 0); }
        }
        self.state().set_sb(sb)
    }
    fn dentry_ops(&self) -> Option<&'static vfs::dentry::DentryOps> {
        (self.state().mount.sb.feature_incompat & crate::superblock::INCOMPAT_CASEFOLD != 0)
            .then_some(&vfs::dentry::casefold::GENERIC_CI_DENTRY_OPS)
    }
}

impl RootfsState {
    fn shutdown(self: &Arc<Self>) {
        let mode = crate::commit_timer::unregister(&self.mount);
        if mode == crate::mount::WritebackState::Closed { return; }
        // The mount is no longer reachable, including when its last writeback fails.
        if let Some(dev) = crate::sysfs::mount_dir(self) {
            crate::surfaces::run_withdraw(&dev);
        }
        if mode == crate::mount::WritebackState::ReadOnly || self.i_sb().is_some_and(|sb| sb.sb_rdonly()) { return; }
        // Linux `generic_shutdown_super` → `put_super` writes back before the
        // final clean mark. Under cross-op batching the whole session's metadata
        // sits in `MountState.shadow`; if the mount drops without an explicit
        // sync it would be LOST. Drain it first, then reap orphans + mark clean,
        // then drain again so the clean bit itself is a durable commit (not
        // staged behind data in a shadow that dies with the mount).
        if crate::rootfs::framecache::writeback_dirty(Some(&self.mount)).is_err()
            || self.mount.commit_batch().is_err() { return; }
        let orphans: alloc::vec::Vec<u32> = self.orphans.lock().drain(..).collect();
        for ino in orphans {
            if let Ok(inode) = self.mount.read_inode(ino) {
                if inode.links_count == 0 {
                    let _ = self.free_orphan_inode(ino);
                }
            }
        }
        // Drop regular-file inode PAs before marking the superblock clean;
        // their bitmap reservations are mount-owned metadata, not live file
        // extents, and must be returned during put_super.
        let _ = self.mount.release_all_inode_prealloc();
        let _ = self.mount.release_all_group_prealloc();
        // ext4_put_super: orphans reaped and no writers remain — mark the fs
        // cleanly unmounted. Best-effort on teardown.
        let _ = self.mount.mark_state_clean();
        let _ = self.mount.commit_batch();
    }
}

#[cfg(test)]
mod tests;
