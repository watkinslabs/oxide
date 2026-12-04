use alloc::sync::Arc;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use vfs::{FileType, Inode};
use vfs::xattr::XattrError;
use sched::live::WaitList;
use ::sync as sync;

use super::super::state::RootfsState;
#[path = "data/acl.rs"]
mod acl;
pub(crate) use acl::set_inode_acl;

/// `i_private` for a regular ext4 file. Stat (size/perm) doesn't pull file
/// contents; read(2)/mmap serve incrementally through the inode's canonical
/// frame store (D8 — no whole-file `Vec` snapshot). `st` carries the owning
/// mount so writes reach its device and journal.
pub(crate) struct Ext4FileData {
    pub(crate) st:        Arc<RootfsState>,
    pub(crate) ino:       u32,
    /// Range changes exclude new direct submissions while existing tokens drain.
    /// Completions retire their tokens without reacquiring admission.
    pub(crate) dio_admission: sched::rwsem::RwSem<()>,
    /// The on-disk `i_flags` word, held in memory the way the reference holds
    /// `EXT4_I(inode)->i_flags`. `stat` needs it for the statx attribute bits,
    /// and re-reading the inode from the device to answer a stat is what made
    /// `newfstatat` cost several times an `openat`.
    pub(crate) raw_flags: core::sync::atomic::AtomicU32,
    pub(crate) size_hint: AtomicU64,
    /// Timestamp metadata has been staged for the current write burst. Linux
    /// dirties the in-core inode on every write but does not journal the same
    /// inode once per `write(2)`; fsync forces the latest value and starts the
    /// next burst.
    pub(crate) timestamp_staged: AtomicBool,
    /// Whether a complete extent-tree walk has warmed the canonical metadata cache.
    pub(crate) extent_precached: AtomicBool,
    /// D8: per-inode PMM frame store. `read`/`write`/`shared_frame` all serve
    /// from THESE frames (read==write==mmap coherency); writeback flushes
    /// dirty (mmap-written) frames to disk. Shared (same `Arc`) with this
    /// inode's `Ext4FileMapping`.
    pub(crate) frames:    Arc<super::super::framecache::Ext4FrameStore>,
    /// Mutations that passed their swapfile check and may still change cached
    /// data or the extent tree. Activation first publishes the inode's
    /// `S_SWAPFILE` flag, then drains this count, so it cannot race a mutation
    /// that observed the file before activation. Whether the file IS a live
    /// swapfile is deliberately NOT recorded here: that lives only in the
    /// inode flag, which is what the generic gate above the filesystem reads.
    pub(crate) swap_mutations: Arc<AtomicU64>,
    /// Waiters for every mutation admitted before swapfile activation.
    pub(crate) swap_wait: WaitList,
    /// Linux `inode->i_dio_count`: extent-remapping operations wait for every
    /// asynchronous direct transfer to retire before changing the mapping.
    /// The count is lifetime state, not another mapping or cache.
    pub(crate) dio_count: AtomicU64,
    pub(crate) dio_wait: WaitList,
    /// Xattrs are loaded on first xattr/ACL access, not during pathname lookup.
    pub(crate) xattrs: Ext4XattrState,
}

/// One sleepable owner serializes lazy load, mutation, persistence and cache
/// publication. No caller can snapshot a cache another mutation is replacing.
pub(crate) struct Ext4XattrState {
    loaded: sched::live::Mutex<bool>,
}

impl Ext4XattrState {
    pub(crate) const fn new() -> Self { Self { loaded: sched::live::Mutex::new(false) } }

    fn loaded_guard<'a>(&'a self, inode: &Inode, st: &RootfsState, ino: u32)
        -> Result<sched::live::MutexGuard<'a, bool>, XattrError>
    {
        // SAFETY: xattr operations run in process context without spinlocks;
        // this per-inode owner covers filesystem I/O and cache publication.
        let mut loaded = unsafe { self.loaded.lock() };
        if !*loaded {
            let store = inode.simple_xattrs().ok_or(XattrError::NotSup)?;
            st.mount.load_xattrs(ino, store).map_err(xattr_error_from_mount)?;
            *loaded = true;
        }
        Ok(loaded)
    }
}

/// A mutation admitted before swap activation. Dropping it makes a pending
/// activation observe that the operation has completed.
pub(crate) struct SwapMutation<'a> { file: &'a Ext4FileData }

/// Lifetime token for one direct transfer. Async ext4 I/O keeps this token in
/// its completion owner; synchronous I/O drops it on return. # C: O(1)
pub(crate) struct DioToken { file: Arc<Ext4FileData> }

impl Drop for DioToken {
    fn drop(&mut self) {
        if self.file.dio_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.file.dio_wait.wake_all();
        }
    }
}

impl Drop for SwapMutation<'_> {
    fn drop(&mut self) { self.file.finish_swap_mutation(); }
}

impl Ext4FileData {
    /// Begin one direct transfer before its extent snapshot is taken. # C: O(1)
    pub(crate) fn begin_dio(self: &Arc<Self>) -> DioToken {
        self.dio_count.fetch_add(1, Ordering::AcqRel);
        DioToken { file: self.clone() }
    }

    /// Wait until all direct transfers have released their extent snapshots.
    /// # C: O(in-flight waiters)
    pub(crate) fn wait_dio(&self) {
        // SAFETY: truncate runs in process context; the predicate is the sole
        // atomic state changed by DioToken::drop, and no lock is held here.
        let _ = unsafe { sched::live::wait_event_uninterruptible(&self.dio_wait,
            || self.dio_count.load(Ordering::Acquire) == 0) };
    }

    /// Close admission before draining outstanding extent snapshots. The guard
    /// spans the change so a new submitter cannot race the final zero count.
    /// # C: O(in-flight completions)
    pub(crate) fn exclude_dio(&self) -> sched::rwsem::RwSemWriteGuard<'_, ()> {
        // SAFETY: process-context mutation enters before taking mapping locks
        // needed by completion, and no spinlock is held while waiting.
        let admission = unsafe { self.dio_admission.write() };
        self.wait_dio();
        admission
    }

    fn finish_swap_mutation(&self) {
        if self.swap_mutations.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.swap_wait.wake_all();
        }
    }

    /// Admit one data/extent mutation unless the inode is a live swapfile.
    /// The increment-before-test order closes the activation race: an activator
    /// that publishes `S_SWAPFILE` waits for every earlier admission, while a
    /// later admission sees the flag and is refused.
    ///
    /// The errno is `ETXTBSY`, the same answer the generic gate gives, because
    /// the two are the same rejection seen from two heights: the generic gate
    /// runs first and answers every ordinary call, and this one exists only to
    /// catch a mutation that raced activation. A different errno here would
    /// make the outcome depend on the timing.
    pub(crate) fn begin_swap_mutation(&self, inode: &Inode) -> Result<SwapMutation<'_>, vfs::VfsError> {
        self.swap_mutations.fetch_add(1, Ordering::AcqRel);
        if inode.is_swapfile() {
            self.finish_swap_mutation();
            return Err(vfs::VfsError::Etxtbsy);
        }
        Ok(SwapMutation { file: self })
    }

    /// Publish swap ownership on the INODE, then wait until every mutation
    /// admitted before publication has finished. The caller must release the
    /// claim if its subsequent validation or persistence step fails.
    pub(crate) fn begin_swap_activation(&self, inode: &Inode) -> Result<(), vfs::VfsError> {
        inode.claim_swapfile()?;
        // SAFETY: activation is process context, the inode claim closes later
        // admissions, and the predicate holds no lock a mutation completion uses.
        let _ = unsafe { sched::live::wait_event_uninterruptible(&self.swap_wait,
            || self.swap_mutations.load(Ordering::Acquire) == 0) };
        Ok(())
    }
    /// Refresh durable usage without replacing a newer buffered EOF. # C: O(1)
    pub(crate) fn refresh_inode_usage(&self, inode: &Inode) {
        if let Ok(i) = self.st.mount.read_inode(self.ino) {
            self.raw_flags.store(i.i_flags, Ordering::Release);
            publish_size_max(inode, i.size);
            inode.set_blocks(i.i_blocks as u64);
        }
    }

    /// Publish durable usage after the operation intentionally selected an
    /// exact EOF, including a shrink or a partially completed extension.
    /// # C: O(1)
    pub(crate) fn refresh_inode_usage_exact(&self, inode: &Inode) {
        if let Ok(i) = self.st.mount.read_inode(self.ino) {
            self.raw_flags.store(i.i_flags, Ordering::Release);
            publish_size(inode, i.size);
            inode.set_blocks(i.i_blocks as u64);
        }
    }
}

/// `i_private` for any non-regular ext4 inode (directory, symlink, char/
/// block dev, FIFO, socket). Stat-only + namespace ops drive off `st`.
pub(crate) struct Ext4StatData {
    pub(crate) st:   Arc<RootfsState>,
    pub(crate) ino:  u32,
    /// In-memory `i_flags`; see [`Ext4FileData::raw_flags`].
    pub(crate) raw_flags: core::sync::atomic::AtomicU32,
    pub(crate) ft:   FileType,
    pub(crate) size: u64,
    /// The ext4 inode image used by directory lookup. Mutations refresh this
    /// same object after their journal transaction commits, matching Linux's
    /// single in-core inode rather than maintaining a name-side cache.
    pub(crate) raw: sync::Spinlock<Arc<crate::inode::Inode>, sync::Inode>,
    pub(crate) raw_valid: AtomicBool,
    /// Cached body for a slow symlink. Linux's `page_get_link` keeps the link
    /// body in the inode page cache after the first read; symlink contents are
    /// immutable, so this is a cache of the device-owned value, not a second
    /// mutation source.
    pub(crate) link_target: sync::Spinlock<Option<Vec<u8>>, sync::Inode>,
    /// Last successful linear-directory block. Linux's ext4 inode keeps this
    /// hint so repeated namespace walks do not rescan a multi-block directory
    /// from block zero every time.
    pub(crate) dir_start_lookup: AtomicU32,
    /// See [`Ext4FileData::extent_precached`].
    pub(crate) extent_precached: AtomicBool,
    /// See [`Ext4XattrState`].
    pub(crate) xattrs: Ext4XattrState,
}

impl Ext4StatData {
    /// Invalidate the cached directory image after a namespace mutation. # C: O(1)
    pub(crate) fn invalidate_raw(&self) { self.raw_valid.store(false, Ordering::Release); }

    /// Publish the parent image obtained by the next authoritative lookup. # C: O(1)
    pub(crate) fn publish_raw(&self, raw: crate::inode::Inode) {
        self.raw_flags.store(raw.i_flags, Ordering::Release);
        *self.raw.lock() = Arc::new(raw);
        self.raw_valid.store(true, Ordering::Release);
    }

    /// Keep the cached ext4 inode image aligned with a VFS project-id update.
    /// Project inheritance reads this image while creating the child.
    pub(crate) fn publish_project_id(&self, projid: u32) {
        let mut raw = (*self.raw.lock()).as_ref().clone();
        raw.i_flags = self.raw_flags.load(Ordering::Acquire);
        raw.i_projid = projid;
        self.publish_raw(raw);
    }

    /// Publish the ext4 flag word into both cache views after FS_IOC_SETFLAGS.
    pub(crate) fn publish_flags(&self, flags: u32) {
        self.raw_flags.store(flags, Ordering::Release);
        let mut raw = (*self.raw.lock()).as_ref().clone();
        raw.i_flags = flags;
        self.publish_raw(raw);
    }

    /// Return the cached parent image with fields owned by the live VFS inode
    /// overlaid. Namespace creation consumes this as Linux consumes its live
    /// `struct inode`, so an ioctl update cannot be lost to an older image.
    pub(crate) fn mutation_parent(&self, inode: &Inode) -> Option<crate::inode::Inode> {
        if !self.raw_valid.load(Ordering::Acquire) { return None; }
        let mut raw = (*self.raw.lock()).as_ref().clone();
        raw.i_flags = self.raw_flags.load(Ordering::Acquire);
        raw.i_projid = inode.projid();
        Some(raw)
    }

    /// Publish only the directory geometry changed by `ext4_append()`. The
    /// namespace transaction owns `i_size`; VFS-owned flags, project ID, and
    /// link-count updates have separate owners and must not be overwritten by
    /// this publication. The parent i_rwsem is sleepable; no raw-cache spinlock
    /// spans the metadata read. # C: 1 inode read
    pub(crate) fn refresh_namespace_size(&self, inode: &Inode) {
        match self.st.mount.read_inode(self.ino) {
            Ok(raw) => self.publish_namespace_geometry(inode, &raw),
            Err(_) => self.invalidate_raw(),
        }
    }

    /// Publish namespace-owned mapping and allocation without overwriting live
    /// ioctl/link owners. Also used when lookup retries an invalidated image.
    /// # C: O(1)
    pub(crate) fn publish_namespace_geometry(&self, inode: &Inode, raw: &crate::inode::Inode) {
        const LAYOUT_FLAGS: u32 = crate::EXT4_INDEX_FL | crate::inode::EXT4_EXTENTS_FL
            | crate::inode::EXT4_INLINE_DATA_FL | crate::inode::EXT4_HUGE_FILE_FL;
        let mut cached = (*self.raw.lock()).as_ref().clone();
        cached.size = raw.size;
        cached.i_blocks = raw.i_blocks;
        cached.i_block = raw.i_block;
        cached.i_flags = (self.raw_flags.load(Ordering::Acquire) & !LAYOUT_FLAGS)
            | (raw.i_flags & LAYOUT_FLAGS);
        cached.i_projid = inode.projid();
        cached.links_count = inode.nlink().min(u16::MAX as u32) as u16;
        inode.set_size(raw.size);
        inode.set_blocks(raw.i_blocks);
        self.publish_raw(cached);
    }

}

/// Recover `(owning mount state, ext4 ino)` from a concrete inode's
/// `i_private`, regardless of which backend data type it carries. Used by
/// `close_hook_free_orphan` to free against the OWNING mount. # C: O(1)
pub(crate) fn ext4_state_of(inode: &Inode) -> Option<(Arc<RootfsState>, u32)> {
    if let Some(f) = inode.private::<Ext4FileData>() { return Some((f.st.clone(), f.ino)); }
    if let Some(s) = inode.private::<Ext4StatData>() { return Some((s.st.clone(), s.ino)); }
    None
}

pub(super) fn xattr_guard(inode: &Inode) -> Result<sched::live::MutexGuard<'_, bool>, XattrError> {
    if let Some(f) = inode.private::<Ext4FileData>() { return f.xattrs.loaded_guard(inode, &f.st, f.ino); }
    if let Some(s) = inode.private::<Ext4StatData>() { return s.xattrs.loaded_guard(inode, &s.st, s.ino); }
    Err(XattrError::NotSup)
}

/// Recover the raw ext4 inode number of a REGULAR-file inode (linkat
/// AT_EMPTY_PATH); `None` for any non-file inode. # C: O(1)
pub(crate) fn ext4_file_ino(inode: &Inode) -> Option<u32> {
    inode.private::<Ext4FileData>().map(|f| f.ino)
}

fn xattr_error_from_mount(e: crate::MountError) -> XattrError {
    XattrError::Fs(super::regular::vfs_error_from_mount(e))
}

fn persist_xattr_entries(inode: &Inode, entries: &[(alloc::string::String, Vec<u8>)])
    -> Result<(), XattrError>
{
    if let Some((st, ino)) = ext4_state_of(inode) {
        let ctime = vfs::inode_times::current_time(inode, vfs::inode_times::realtime_now_ns());
        let update = crate::xattr::XattrUpdate { mode: None, flags: None, ctime };
        st.mount.store_xattrs_with_update(ino, entries, Some(update), || {
            inode.set_times(None, None, ctime).map_err(|_| crate::MountError::BadBlock)
        }).map_err(xattr_error_from_mount)?;
    }
    Ok(())
}

/// Linux's `ext4_xattr_user` handler is present only while the mounted
/// superblock's `XATTR_USER` policy is enabled.  The option defaults on, but
/// the decision belongs to the owning ext4 mount rather than to the generic
/// VFS xattr layer.
fn user_xattr_allowed(inode: &Inode, name: &str) -> Result<(), XattrError> {
    if !name.starts_with("user.") { return Ok(()); }
    let Some((st, _)) = ext4_state_of(inode) else { return Err(XattrError::NotSup); };
    if st.mount.behaviour().user_xattr { Ok(()) } else { Err(XattrError::NotSup) }
}

/// `ext4_xattr_get` — the value for `name`.
///
/// The two ACL names are stored as this filesystem's own record, not as the
/// interchange blob a caller sets and gets, so they convert here. Without the
/// conversion `getfacl` is handed a version this format's reader rejects and the
/// permission check cannot decode the ACL that is supposed to decide it.
/// # C: O(log N_xattr)
pub(crate) fn get_inode_xattr(inode: &Inode, name: &str) -> Result<Vec<u8>, XattrError> {
    user_xattr_allowed(inode, name)?;
    let _xattrs = xattr_guard(inode)?;
    let store = inode.simple_xattrs().ok_or(XattrError::NotSup)?;
    let stored = store.get(name).ok_or(XattrError::NotFound)?;
    if vfs::posix_acl::AclType::from_xattr_name(name).is_some() {
        return vfs::posix_acl::disk::xattr_from_disk(&stored).map_err(vfs::posix_acl::disk::xattr_error);
    }
    Ok(stored)
}

/// `ext4_xattr_set`: validate flags against the inode cache, commit the full
/// new xattr set to disk, then publish it in-core. # C: O(N_xattr)+journal I/O
pub(crate) fn set_inode_xattr(inode: &Inode, name: &str, value: Vec<u8>, create: bool, replace: bool)
    -> Result<(), XattrError>
{
    user_xattr_allowed(inode, name)?;
    let mut xattrs = xattr_guard(inode)?;
    let value = if vfs::posix_acl::AclType::from_xattr_name(name).is_some() {
        vfs::posix_acl::disk::disk_from_xattr(&value).map_err(vfs::posix_acl::disk::xattr_error)?
    } else {
        value
    };
    let store = inode.simple_xattrs().ok_or(XattrError::NotSup)?;
    let mut entries = store.entries();
    let pos = entries.iter().position(|(n, _)| n == name);
    if create && pos.is_some() { return Err(XattrError::Exists); }
    if replace && pos.is_none() { return Err(XattrError::NotFound); }
    match pos {
        Some(idx) => entries[idx].1 = value,
        None => entries.push((alloc::string::String::from(name), value)),
    }
    if let Err(error) = persist_xattr_entries(inode, &entries) {
        *xattrs = false;
        return Err(error);
    }
    store.replace_all(&entries);
    Ok(())
}

/// `ext4_xattr_set` remove path: commit removal before updating the cache.
/// # C: O(N_xattr)+journal I/O
pub(crate) fn remove_inode_xattr(inode: &Inode, name: &str) -> Result<(), XattrError> {
    user_xattr_allowed(inode, name)?;
    let mut xattrs = xattr_guard(inode)?;
    let store = inode.simple_xattrs().ok_or(XattrError::NotSup)?;
    let mut entries = store.entries();
    let Some(pos) = entries.iter().position(|(n, _)| n == name) else {
        return Err(XattrError::NotFound);
    };
    entries.remove(pos);
    if let Err(error) = persist_xattr_entries(inode, &entries) {
        *xattrs = false;
        return Err(error);
    }
    store.replace_all(&entries);
    Ok(())
}

pub(crate) fn list_inode_xattrs(inode: &Inode) -> Result<Vec<String>, XattrError> {
    let _xattrs = xattr_guard(inode)?;
    inode.simple_xattrs().map(|store| store.list_names().into_iter()
        .filter(|name| !name.starts_with('\0')).collect()).ok_or(XattrError::NotSup)
}

/// Publish one file size to every reader that answers a question with it.
///
/// Three of these existed: the VFS inode's `i_size`, the `Ext4FileData`
/// size hint, and the frame store's own `size`. The page-fault path computes
/// how much of a page is file-valid from the FIRST, while `read_framed` clamps
/// what it will supply to the THIRD and short-reads past it. Any site that
/// moved one without the others left a window in which the fault asked for
/// more than the backing would give — a short fill on a mid-file page, which
/// the fault path rules fatal and reports as SIGBUS. The reference keeps one
/// `i_size` for both the bound and the clamp; this keeps ours in step.
/// # C: O(1)
pub(crate) fn publish_size(inode: &Inode, size: u64) {
    inode.set_size(size);
    if let Some(d) = inode.private::<Ext4FileData>() {
        d.size_hint.store(size, Ordering::Release);
        d.frames.set_size(size);
    }
}

/// Publish a buffered-write growth without allowing a concurrent writer to
/// publish an older size afterward. The size hint is the monotonic admission
/// point; the VFS inode and frame store are the two readers that receive the
/// resulting value. Shrink/setattr paths use `publish_size` because they have
/// already serialized the new on-disk size under their metadata owner.
/// # C: O(1)
pub(crate) fn publish_size_max(inode: &Inode, size: u64) {
    let Some(d) = inode.private::<Ext4FileData>() else {
        inode.i_size_fetch_max(size);
        return;
    };
    #[cfg_attr(not(feature = "debug-wakelat"), allow(unused_variables))]
    let previous = d.size_hint.fetch_max(size, Ordering::AcqRel);
    let published = previous.max(size);
    // DIAG (debug-wakelat): a buffered file whose size climbs past ~16MB is the
    // systemd-hwdb unbounded/circular-trie signature (hwdb.bin should be ~13.5MB).
    // Keep this diagnostic at the same canonical size publication boundary.
    #[cfg(feature = "debug-wakelat")]
    if published >> 23 != previous >> 23 {
        klog::write_raw(b"[FCSIZE ino="); klog::write_dec_u64(d.ino as u64);
        klog::write_raw(b" size="); klog::write_dec_u64(published);
        klog::write_raw(b"]\n");
    }
    inode.i_size_fetch_max(published);
    d.frames.set_size(published);
}

#[cfg(not(target_os = "oxide-kernel"))]
impl crate::rootfs::RootfsState {
    /// Hosted observation of an actual outstanding transfer and exclusive
    /// range admission. Neither observation changes the transfer count.
    /// # C: O(1)
    pub fn draining_dio_for_tests(&self, inode: &vfs::Inode) -> bool {
        inode.private::<Ext4FileData>().is_some_and(|d| d.dio_count.load(Ordering::Acquire) != 0
            && d.dio_admission.try_read().is_none())
    }

    /// Observe exclusive mapping ownership while the poll worker waits on quota.
    /// # C: O(1)
    pub fn mapping_excluded_for_tests(&self, inode: &vfs::Inode) -> bool {
        inode.private::<Ext4FileData>().is_some_and(|d| d.frames.invalidate_lock.try_read().is_none())
    }

}
