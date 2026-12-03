// Per-mount ext4 state: the owning `Mount`, its canonical per-inode frame
// stores, and that mount's O_TMPFILE orphan set. Every path/inode operation a
// mount performs goes through its own `RootfsState`, so a second mount
// (e.g. /home, a tools volume) can never read through the first
// mount's device nor corrupt its orphan tracking — Stage 3 of the
// disk-rootfs de-singletonisation.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use block::BlockDevice;
use block::types::{BlockError, KResult};
use ::sync as sync;
use crate::Mount;

/// One mounted ext4 filesystem's kernel-side state.
pub struct RootfsState {
    /// Owning mount (its own dev/sb/state — `mount.rs`).
    pub mount: Arc<Mount>,
    /// Per-mount ceiling for legacy direct/indirect inodes. Extent inodes use
    /// the VFS superblock's larger `s_maxbytes`. Immutable after mount.
    pub(crate) bitmap_maxbytes: u64,
    /// `i_sb` backref (Linux `inode->i_sb` / `s_fs_info ↔ sb`). Back-stamped
    /// by `FileSystem::set_sb` before VFS asks the backend to construct its
    /// root inode. Every `Ext4*Inode::i_sb()` upgrades this, so `fsid()`
    /// derives from the per-instance `sb.s_dev` (Linux `st_dev`), not a
    /// hardcoded constant. PER MOUNT.
    pub sb: sync::Spinlock<Weak<vfs::SuperBlock>, sync::Inode>,
    /// Canonical regular-file data stores keyed by `(ino, generation)`. Linux
    /// binds an address_space to the in-core inode identity, not to a recycled
    /// inode number; the generation prevents a stale store from being reused
    /// by a later incarnation of the same on-disk slot.
    pub(crate) frame_stores: sync::Spinlock<
        BTreeMap<(u32, u32), Weak<super::framecache::Ext4FrameStore>>, sync::Inode>,
    /// The reserved boot-loader inode has no pathname VFS inode to supply an
    /// `i_rwsem`; this is its single operation lock for `SWAP_BOOT`.
    pub(crate) boot_swap: sched::live::Mutex<()>,
    /// Construction handoff consumed by `set_sb`. Runtime key access goes
    /// only through the VFS superblock's `s_master_keys` slot.
    master_keys_handoff: sync::Spinlock<Option<Arc<fscrypt::Keyring>>, sync::Inode>,
    /// O_TMPFILE orphan inodes pending cleanup. `create_anonymous`
    /// inserts; `link_inode` removes; the close-path frees only if the
    /// closed inode is in this set. PER MOUNT.
    pub orphans: sync::Spinlock<Vec<u32>, sync::Tty>,
    /// Page-cache hit / miss counters (boot trace proof of cache use).
    pub cache_hits:   core::sync::atomic::AtomicU64,
    pub cache_misses: core::sync::atomic::AtomicU64,
}

impl RootfsState {
    /// Build state around an opened `Mount`.
    /// # C: O(1)
    pub fn new(mount: Arc<Mount>) -> Arc<Self> {
        mount.install_self(&mount);
        mount.mmp.install_mount(&mount);
        let wr_start = crate::sysfs::disk::sectors_written(&mount);
        mount.install_write_start(wr_start);
        let master_keys = fscrypt::Keyring::new();
        if let Some(dummy) = mount.opts().dummy_policy {
            master_keys.insert_system(dummy.policy().key, fscrypt::mount::dummy_master_key());
        }
        let st = Arc::new(Self {
            bitmap_maxbytes: mount.sb.bitmap_max_file_size(),
            mount,
            sb: sync::Spinlock::new(Weak::new()),
            frame_stores: sync::Spinlock::new(BTreeMap::new()),
            boot_swap: sched::live::Mutex::new(()),
            master_keys_handoff: sync::Spinlock::new(Some(master_keys)),
            orphans: sync::Spinlock::new(Vec::new()),
            cache_hits:   core::sync::atomic::AtomicU64::new(0),
            cache_misses: core::sync::atomic::AtomicU64::new(0),
        });
        // Every mount announces itself: the reports it publishes are per
        // mount, and this is the one point every open path funnels through.
        crate::surfaces::note_mounted(&st);
        st
    }

    /// Finalize first-mount options before constructing state derived from
    /// them, including the common dummy keyring. # C: O(MAXQUOTAS)
    pub fn new_configured(mount: &Arc<Mount>, ctx: &mut crate::mount_opts::Ext4MountOpts)
        -> vfs::KResult<Arc<Self>>
    {
        let feat = crate::mount_opts::Ext4Features {
            quota: mount.sb.has_quota(),
            project: mount.live_has_project(),
            encrypt: mount.live_feature_incompat() & crate::superblock::INCOMPAT_ENCRYPT != 0,
        };
        let mut next = alloc::boxed::Box::new(mount.opts());
        crate::mount_opts::configure_parsed(ctx, &feat, &mut next, false)?;
        mount.set_opts(*next);
        Ok(Self::new(mount.clone()))
    }

    /// On-disk feature bits used by mount-option admission. # C: O(1)
    pub fn fs_features(&self) -> crate::mount_opts::Ext4Features {
        crate::mount_opts::Ext4Features {
            quota: self.mount.sb.has_quota(),
            project: self.mount.live_has_project(),
            encrypt: self.mount.live_feature_incompat() & crate::superblock::INCOMPAT_ENCRYPT != 0,
        }
    }

    /// Return the one data store for `ino`, creating it before an inode is
    /// published when a path helper reaches the file first. # C: O(log N)
    pub(crate) fn frame_store(self: &Arc<Self>, ino: u32, generation: u32, size: u64)
        -> (Arc<super::framecache::Ext4FrameStore>, Arc<vmm::FileRmap>)
    {
        let mut stores = self.frame_stores.lock();
        if let Some(store) = stores.get(&(ino, generation)).and_then(Weak::upgrade) {
            if store.accepts_inode() {
                // The canonical inode supplies the current size. A store can
                // predate a size publication, but must never remain below the
                // inode bound used by a page fault; otherwise a valid mid-file
                // fill is misreported as a short read and becomes SIGBUS.
                store.set_size_max(size);
                let rmap = store.file_rmap();
                return (store, rmap);
            }
        }
        let (store, rmap) = super::framecache::Ext4FrameStore::new(self.clone(), ino, generation, size);
        stores.insert((ino, generation), Arc::downgrade(&store));
        (store, rmap)
    }

    /// Retire only the registry entry owned by `store`. A replacement may
    /// already occupy the same on-disk incarnation key after the last strong
    /// reference began dropping, so key equality alone is insufficient.
    /// # C: O(log N)
    pub(crate) fn retire_frame_store(&self, ino: u32, generation: u32,
        store: &Weak<super::framecache::Ext4FrameStore>)
    {
        let key = (ino, generation);
        let mut stores = self.frame_stores.lock();
        if stores.get(&key).is_some_and(|registered| Weak::ptr_eq(registered, store)) {
            stores.remove(&key);
        }
    }

    /// Snapshot of the options in force on this mount.
    ///
    /// Reads through to the `Mount`, which OWNS them: the consumers that act on
    /// the behavioural half (directory ceiling, discard on free, journal I/O
    /// priority, data ordering) all live below this object and could not see an
    /// option stored above them. # C: O(MAXQUOTAS)
    pub fn opts(&self) -> crate::mount_opts::Ext4SbOpts { self.mount.opts() }

    /// Parse `data` and fold its options into this mount's option state.
    /// `quota_loaded` selects remount semantics. Nothing is applied unless the
    /// whole data string is accepted. # C: O(len(data))
    /// `next` is boxed and this stays out of its caller's frame for the reason
    /// given on `mount_opts::configure`: this runs on the root-filesystem mount
    /// path, the deepest chain the stack-depth gate measures.
    #[inline(never)]
    pub fn configure_mount_opts(&self, data: &str, quota_loaded: bool) -> vfs::KResult<()> {
        let feat = self.fs_features();
        let mut next = alloc::boxed::Box::new(self.opts());
        let mut ctx = crate::mount_opts::parse_data(data, next.behaviour)?;
        ctx.admit_remount(&next)?;
        crate::mount_opts::configure_parsed(&mut ctx, &feat, &mut next, quota_loaded)?;
        self.mount.set_opts(*next);
        Ok(())
    }

    /// Finish an ALREADY-PARSED first-mount option context against this
    /// filesystem's features. The parse ran before the open so `noload` could
    /// be honoured; this is the half that needed the open to have happened.
    /// # C: O(MAXQUOTAS)
    /// Back-stamp the owning VFS `SuperBlock` (`FileSystem::set_sb`). # C: O(1)
    pub fn set_sb(self: &Arc<Self>, sb: Weak<vfs::SuperBlock>) -> vfs::KResult<()> {
        self.mount.set_vfs_superblock(sb.clone());
        let setup = (|| -> vfs::KResult<()> {
            let live = sb.upgrade().ok_or(vfs::VfsError::Enodev)?;
            let keys = self.master_keys_handoff.lock().take().ok_or(vfs::VfsError::Eio)?;
            fscrypt_vfs::install_keyring(&live, keys)?;
            live.set_fs_info(self.clone());
            live.set_fscrypt_operations(Arc::new(super::inode::crypt::Ext4CryptOps))?;
            live.set_maxbytes(self.mount.sb.max_file_size());
            // Publish ext4's on-disk timestamp range before inode use.
            let (gran, min, max) =
                crate::timestamp::time_range_for_inode_size(self.mount.sb.inode_size as usize);
            live.set_time_gran(gran);
            live.set_time_range(min, max);
            if self.mount.live_feature_incompat() & crate::superblock::INCOMPAT_CASEFOLD != 0 {
                let strict = self.mount.live_encoding_flags() & 1 != 0;
                vfs::dentry::casefold::sb_enable_casefold(&live, "utf8", strict)
                    .map_err(|_| vfs::VfsError::Einval)?;
            }
            *self.sb.lock() = sb.clone();
            self.enable_mount_quotas(&live, false)?;
            if live.sb_rdonly() {
                let mut quotas = super::mountquota::OrphanQuotaScope::new(self, &live);
                self.mount.finish_orphan_recovery_scoped(true, &mut quotas)
                    .map_err(|_| vfs::VfsError::Eio)?;
            } else {
                self.mount.finish_orphan_recovery(false).map_err(|_| vfs::VfsError::Eio)?;
            }
            if !live.sb_rdonly() { self.mount.begin_batch(); }
            Ok(())
        })();
        if let Err(err) = setup {
            crate::commit_timer::unregister(&self.mount);
            let clean = !self.mount.journal_aborted.load(Ordering::Acquire);
            let _ = self.mount.stop_mmp(clean);
            if let Some(dev) = crate::sysfs::mount_dir(self) { crate::surfaces::run_withdraw(&dev); }
            self.mount.set_vfs_superblock(Weak::new());
            *self.sb.lock() = Weak::new();
            return Err(err);
        }
        Ok(())
    }

    /// Turn on every quota class this mount's options + on-disk features ask
    /// for. Delegates to `mountquota`. # C: O(quota files)
    pub(crate) fn enable_mount_quotas(self: &Arc<Self>, sb: &Arc<vfs::SuperBlock>, allow_readonly: bool) -> vfs::KResult<()> {
        super::mountquota::enable_mount_quotas(self, sb, allow_readonly)
    }

    /// Owning `SuperBlock` (`i_sb`), if the SB is built and live. # C: O(1)
    pub fn i_sb(&self) -> Option<Arc<vfs::SuperBlock>> { self.sb.lock().upgrade() }

    /// Open `dev` as a fresh ext4 mount + state.
    /// # C: O(N_groups + 1024)
    // Keep mount construction in its own frame: the rootfs boot phase has a
    // deliberately bounded kernel stack, and the MountState working set must
    // not be retained underneath the caller's boot locals.
    #[inline(never)]
    pub fn open(dev: Arc<dyn BlockDevice>) -> KResult<Arc<Self>> {
        let mount = Mount::open_with_orphan_cleanup(dev, false).map_err(|_| BlockError::Eio)?;
        Ok(Self::new(Arc::new(mount)))
    }

    /// # C: O(1)
    pub fn orphan_insert(&self, ino: u32) { self.orphans.lock().push(ino); }
    /// # C: O(N orphans)
    pub fn orphan_remove(&self, ino: u32) -> bool {
        let mut g = self.orphans.lock();
        if let Some(pos) = g.iter().position(|&i| i == ino) { g.swap_remove(pos); true } else { false }
    }
    /// # C: O(N orphans)
    pub fn orphan_contains(&self, ino: u32) -> bool { self.orphans.lock().iter().any(|&i| i == ino) }

    /// (hits, misses) snapshot.
    /// # C: O(1)
    pub fn cache_stats(&self) -> (u64, u64) {
        (self.cache_hits.load(Ordering::Relaxed), self.cache_misses.load(Ordering::Relaxed))
    }

    /// The filesystem's STABLE identity — the folded on-disk UUID `statfs`
    /// reports as `f_fsid`, which survives across mounts.
    ///
    /// NOT `st_dev`. `st_dev` is the per-mount ephemeral `sb.s_dev`, reached
    /// through [`vfs::Inode::fsid`], and it is what an fsnotify mark keys on.
    /// The two are different number spaces and this one is neither a
    /// substitute for nor derivable from the other.
    ///
    /// Delegates rather than deriving: the fold has exactly one implementation
    /// so a caller cannot be handed two different "identities" for one
    /// filesystem. It previously computed a SECOND, incompatible hash of the
    /// same UUID while documenting itself as `st_dev` — three numbers claiming
    /// to be one filesystem's identity, two of them documented as each other.
    /// # C: O(1)
    pub fn uuid_fsid(&self) -> Result<u64, crate::MountError> {
        Ok(crate::superblock::uuid_to_fsid(&self.mount.fs_uuid()?))
    }

    /// Whole-path lookup → ext4 inode number.
    /// # C: O(path components × dir size)
    pub fn lookup_path(&self, path: &[u8]) -> Option<u32> { self.mount.lookup_path(path).ok() }

    /// Resolve a single child in directory `dir_ino`.
    /// # C: O(N_entries in dir)
    pub fn lookup_child_ino(&self, dir_ino: u32, name: &str) -> Option<u32> {
        self.lookup_child_ino_result(dir_ino, name).ok()
    }

    /// Resolve one child without discarding backend lookup errors. # C: O(N_entries)
    pub fn lookup_child_ino_result(&self, dir_ino: u32, name: &str) -> Result<u32, crate::MountError> {
        self.lookup_child_ino_bytes_result(dir_ino, name.as_bytes())
    }

    /// Resolve one stored child name without text conversion. # C: O(N_entries)
    pub(crate) fn lookup_child_ino_bytes_result(&self, dir_ino: u32, name: &[u8])
        -> Result<u32, crate::MountError> {
        let dir = self.mount.read_inode(dir_ino)?;
        self.mount.lookup_in_dir(&dir, name)
    }

    /// Resolve a child and return the authoritative parent image used. # C: O(1) I/O + O(N_entries)
    pub fn lookup_child_ino_with_inode(&self, dir_ino: u32, name: &str)
        -> Result<(crate::inode::Inode, u32), crate::MountError>
    {
        self.lookup_child_ino_bytes_with_inode(dir_ino, name.as_bytes())
    }

    /// Resolve one stored child name and retain its authoritative parent image.
    /// # C: O(1) I/O + O(N_entries)
    pub(crate) fn lookup_child_ino_bytes_with_inode(&self, dir_ino: u32, name: &[u8])
        -> Result<(crate::inode::Inode, u32), crate::MountError> {
        let dir = self.mount.read_inode(dir_ino)?;
        let child = self.mount.lookup_in_dir(&dir, name)?;
        Ok((dir, child))
    }

    /// Resolve one prepared fscrypt search and retain its parent image.
    /// # C: O(1) I/O + directory lookup
    pub(crate) fn lookup_child_search_with_inode(&self, dir_ino: u32,
        search: &fscrypt::name::Search) -> Result<(crate::inode::Inode, u32), crate::MountError> {
        let dir = self.mount.read_inode(dir_ino)?;
        let child = self.mount.lookup_in_dir_search(&dir, search, 0)?.0;
        Ok((dir, child))
    }

    /// Iterate dir entries at `path`, calling `f(name, file_type)`.
    /// # C: O(N entries)
    pub fn read_dir<F: FnMut(&[u8], u8)>(&self, path: &[u8], mut f: F) -> Option<()> {
        let ino = self.mount.lookup_path(path).ok()?;
        let inode = self.mount.read_inode(ino).ok()?;
        if !inode.is_dir() { return None; }
        let blk = self.mount.read_file_block(&inode, 0).ok()?;
        let _ = crate::iter_active(&blk, |e| {
            if e.name == b"." || e.name == b".." { return true; }
            f(e.name, e.file_type);
            true
        });
        Some(())
    }

    /// Read whole file at `path` via its canonical frame store.
    /// # C: O(file size)
    pub fn read_file(self: &Arc<Self>, path: &[u8]) -> Option<Vec<u8>> {
        let ino = self.mount.lookup_path(path).ok()?;
        let inode = self.mount.read_inode(ino).ok()?;
        if !inode.is_reg() { return None; }
        let total = inode.size as usize;
        let mut out = alloc::vec![0u8; total];
        let file = self.wrap_file(ino)?;
        let (store, _rmap) = self.frame_store(ino, inode.generation, inode.size);
        let was_resident = store.mincore_page(0);
        file.read(0, &mut out).ok()?;
        if was_resident { self.cache_hits.fetch_add(1, Ordering::Relaxed); }
        else { self.cache_misses.fetch_add(1, Ordering::Relaxed); }
        Some(out)
    }

    /// Read full bytes of regular file `ino` (refresh path).
    /// # C: O(file size)
    pub fn read_full_file(&self, ino: u32) -> Option<Vec<u8>> {
        let inode = self.mount.read_inode(ino).ok()?;
        if !inode.is_reg() { return None; }
        let bs = self.mount.sb.block_size as usize;
        let total = inode.size as usize;
        let n_blocks = (total + bs - 1) / bs;
        let mut out = Vec::with_capacity(total);
        for k in 0..n_blocks {
            let blk = match self.mount.read_file_block(&inode, k as u32) {
                Ok(b)  => b,
                Err(crate::MountError::NotFound) => alloc::vec![0u8; bs],
                Err(_) => return None,
            };
            // DIAG (debug-mount): for LARGE files (libc.so.6 ~2.4 MB) log the
            // content of block 487 (file off 0x1e7000 — where libc's .bss lock
            // lives). On a clean boot this is libc's real .data bytes; on a
            // wedged boot, if read_full_file mis-maps the block, it shows
            // ANOTHER block's bytes (e.g. "/lib64/..."). Names which block read
            // returned wrong content.
            #[cfg(feature = "debug-mount")]
            if total > 0x180000 && k == 487 {
                // Also resolve the physical block: if PHYS varies across reads
                // → extent-mapping race; if PHYS is stable but the bytes vary →
                // data-read race in virtio-blk.
                let phys = self.mount.resolve_pblock(&inode, k as u32).unwrap_or(0);
                klog::write_raw(b"[mnt] LIBCBLK ino=");
                klog::write_dec_u64(ino as u64);
                klog::write_raw(b" phys=");
                klog::write_dec_u64(phys);
                klog::write_raw(b" b0_3=");
                for i in 0..4usize { klog::write_hex_u64(blk.get(i).copied().unwrap_or(0) as u64); klog::write_raw(b","); }
                klog::write_raw(b" b0xfe8=");
                klog::write_hex_u64(blk.get(0xfe8).copied().unwrap_or(0) as u64);
                klog::write_raw(b"\n");
            }
            let take = core::cmp::min(bs, total - out.len());
            out.extend_from_slice(&blk[..take]);
        }
        Some(out)
    }

    /// Read regular file `ino` through its canonical frame store.
    /// Short read past EOF; holes read as zero. # C: O(dst.len)
    pub fn read_cached(self: &Arc<Self>, ino: u32, off: u64, dst: &mut [u8]) -> Result<usize, ()> {
        let inode = self.mount.read_inode(ino).map_err(|_| ())?;
        if !inode.is_reg() { return Err(()); }
        let file = self.wrap_file(ino).ok_or(())?;
        let (store, _rmap) = self.frame_store(ino, inode.generation, inode.size);
        let was_resident = store.mincore_page(off);
        let n = file.read(off, dst).map_err(|_| ())?;
        if was_resident { self.cache_hits.fetch_add(1, Ordering::Relaxed); }
        else { self.cache_misses.fetch_add(1, Ordering::Relaxed); }
        Ok(n)
    }

    /// Non-growing first-block overwrite through the canonical buffered owner.
    /// # C: O(data.len + inode writeback + journal commit)
    pub fn write_file(self: &Arc<Self>, path: &[u8], data: &[u8]) -> Option<()> {
        let ino = self.mount.lookup_path(path).ok()?;
        let inode = self.wrap_file(ino)?;
        let _writer = inode.inode_lock();
        let bs = self.mount.sb.block_size as usize;
        if data.len() > bs || data.len() as u64 > inode.size() { return None; }
        if inode.write(0, data).ok()? != data.len() { return None; }
        inode.i_mapping()?.writeback().ok()?;
        crate::rootfs::inode::regular::ext4_sync_file(&inode, false).ok()?;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::sync::Arc;

    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    use sync::TaskList;

    use super::RootfsState;

    const IMAGE: &[u8] = include_bytes!("../../tests/mini.img");
    const SECTOR: u32 = 512;

    fn mount() -> Arc<crate::Mount> {
        let capacity = (IMAGE.len() as u64) / SECTOR as u64;
        let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, capacity);
        let mut request = BlockRequest {
            op: BlockOp::Write,
            start_block: 0,
            len_blocks: capacity as u32,
            buffer: IMAGE.to_vec(),
            ..Default::default()
        };
        disk.submit_sync(&mut request).expect("seed ext4 image");
        let device: Arc<dyn BlockDevice> = disk;
        Arc::new(crate::Mount::open(device).expect("open ext4 image"))
    }

    #[test]
    fn frame_store_identity_includes_inode_generation() {
        let state = RootfsState::new(mount());
        let (first, _first_rmap) = state.frame_store(17, 0x1000, 4096);
        let (same_inode, _same_rmap) = state.frame_store(17, 0x1000, 8192);
        let (reincarnated_inode, _reincarnated_rmap) = state.frame_store(17, 0x1001, 4096);

        assert!(Arc::ptr_eq(&first, &same_inode),
            "one inode incarnation must retain one canonical address_space");
        assert!(!Arc::ptr_eq(&first, &reincarnated_inode),
            "a recycled inode number must not inherit the old page cache");
    }

    #[test]
    fn frame_store_registry_does_not_retain_dead_incarnations() {
        let state = RootfsState::new(mount());

        for generation in 1..=128 {
            drop(state.frame_store(17, generation, 4096));
        }

        assert!(state.frame_stores.lock().is_empty(),
            "the mount registry must not outlive its canonical inode mappings");
    }

    #[test]
    fn stale_frame_store_retirement_preserves_replacement() {
        let state = RootfsState::new(mount());
        let (old, old_rmap) = state.frame_store(17, 0x1000, 4096);
        let stale = Arc::downgrade(&old);
        drop(old);
        drop(old_rmap);

        let (replacement, _replacement_rmap) = state.frame_store(17, 0x1000, 8192);
        state.retire_frame_store(17, 0x1000, &stale);
        let (found, _found_rmap) = state.frame_store(17, 0x1000, 8192);

        assert!(Arc::ptr_eq(&replacement, &found),
            "late retirement must not remove a replacement mapping");
    }
}
