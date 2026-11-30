/// Update the per-mount option bits on the mount at dentry `d` from a mount(2)
/// MS_* REQUEST mask (mapped to MNT_* via [`ms_to_mnt`], D10). Setting RDONLY
/// while writers are active fails with EBUSY (Linux `mnt_hold_writers`).
/// # C: O(log N)
pub fn remount_flags(d: &Arc<Dentry>, flags: u64) -> KResult<()> {
    let namespace = current_namespace();
    let m = mount_exact_at(namespace.id(), d).ok_or(VfsError::Einval)?;
    remount_flags_by_id(m.mnt_id, flags)
}

/// As [`remount_flags`] but identifies the mount by the `mnt_id` the path walk
/// CROSSED INTO (Linux `do_reconfigure_mnt` keys on `path->mnt`, not a
/// re-derived dentry). The MS_REMOUNT walk follows the mount at its final
/// component, so the resolved dentry is the mounted-fs ROOT — which
/// `mount_exact_at` cannot map back to a mount (a root is not a mountpoint) and
/// a pseudo-fs `s_root` is SHARED across instances. The crossed-into `mnt_id`
/// is unambiguous: systemd's `ProtectKernelTunables=` RO-remount of the sandbox
/// `/proc/sys` bind then succeeds instead of EINVAL (step NAMESPACE status=226
/// once the procfs replication exposed the remount). # C: O(log N)
pub fn remount_flags_by_id(mnt_id: u64, flags: u64) -> KResult<()> {
    let pin = MountPin::by_id(mnt_id).ok_or(VfsError::Einval)?;
    let m = pin.mount();
    // [D32] Uniform cross-ns guard via `check_mnt` (the ns-AGNOSTIC `mount_by_id`
    // arena lookup must be gated before mutating a by-id handle).
    if !check_mnt(m) { return Err(VfsError::Einval); }
    apply_remount(m, flags)
}

/// `mount(2) MS_REMOUNT` for a non-bind remount: update the superblock flags
/// through `SuperBlock::reconfigure_super` first, then commit the per-mount
/// `MNT_*` option bits. A backend remount failure leaves both flag sets
/// unchanged, matching Linux's fail-before commit shape. # C: O(dirty)
pub fn remount_super_flags_by_id(mnt_id: u64, flags: u64, data: &str) -> KResult<()> {
    let pin = MountPin::by_id(mnt_id).ok_or(VfsError::Einval)?;
    let m = pin.mount();
    if !check_mnt(m) { return Err(VfsError::Einval); }
    m.sb.with_s_umount_write(|| {
        {
            let _write = MOUNT_WRITE.lock();
            let (_, new) = proposed_mnt_flags(m, flags);
            if !can_change_locked_flags(m, new) { return Err(VfsError::Eperm); }
        }
        let sb_set = ms_to_sb(flags);
        m.sb.reconfigure_locked(sb_set, SB_REMOUNT_MASK & !sb_set, data, || Ok(()))?;
        let _write = MOUNT_WRITE.lock();
        let (_, new) = proposed_mnt_flags(m, flags);
        m.flags.store(new, Ordering::Release);
        mntns::bump_gen(m.namespace_id());
        Ok(())
    })
}

/// Shared option update for both [`remount_flags`] variants. `flags` is the
/// mount(2) MS_* REQUEST mask; it is mapped to the per-mount MNT_* space
/// ([`ms_to_mnt`]) before being committed (D10). # C: O(1)
fn apply_remount(m: &Arc<Mount>, flags: u64) -> KResult<()> {
    m.sb.with_s_umount_read(|| {
        let _write = MOUNT_WRITE.lock();
        let (old, new) = proposed_mnt_flags(m, flags);
        if !can_change_locked_flags(m, new) { return Err(VfsError::Eperm); }
        let _hold = if new & MNT_RDONLY != 0 && old & MNT_RDONLY == 0 {
            Some(write_access::WriterHold::new(m)?)
        } else { None };
        m.flags.store(new, Ordering::Release);
        mntns::bump_gen(m.namespace_id());
        Ok(())
    })
}

fn proposed_mnt_flags(m: &Arc<Mount>, flags: u64) -> (u64, u64) {
    let old = m.flags.load(Ordering::Acquire);
    // MS_REMOUNT preserves the current atime mode when the request names none
    // (Linux `path_mount`, "The default atime for remount is preservation").
    let new = (old & !MNT_OPTION_MASK) | (ms_to_mnt_remount(flags, old) & MNT_OPTION_MASK);
    (old, new)
}

const SB_REMOUNT_MASK: u64 = crate::superblock::SB_RDONLY
    | crate::superblock::SB_SYNCHRONOUS
    | crate::superblock::SB_MANDLOCK
    | crate::superblock::SB_DIRSYNC
    | crate::superblock::SB_LAZYTIME;

fn ms_to_sb(flags: u64) -> u64 {
    let mut sb = 0;
    if flags & crate::mount::MS_RDONLY != 0 { sb |= crate::superblock::SB_RDONLY; }
    if flags & crate::mount::MS_SYNCHRONOUS != 0 { sb |= crate::superblock::SB_SYNCHRONOUS; }
    if flags & crate::mount::MS_MANDLOCK != 0 { sb |= crate::superblock::SB_MANDLOCK; }
    if flags & crate::mount::MS_DIRSYNC != 0 { sb |= crate::superblock::SB_DIRSYNC; }
    if flags & crate::mount::MS_LAZYTIME != 0 { sb |= crate::superblock::SB_LAZYTIME; }
    sb
}

/// Write a prepared option update. Admission and namespace-generation changes
/// belong to the owning transaction in `idmapped.rs`; keeping this write
/// primitive policy-free leaves one mount-setattr prepare/commit authority.
pub(super) fn write_mnt_attrs(m: &Arc<Mount>, set_mnt: u64, clr_mnt: u64) {
    let old = m.flags.load(Ordering::Acquire);
    let set = set_mnt & MNT_OPTION_MASK;
    let clr = clr_mnt & MNT_OPTION_MASK;
    m.flags.store((old & !clr) | set, Ordering::Release);
}

/// [D52] `mount_setattr(2)` on the mount the path walk CROSSED INTO, identified
/// by `mnt_id` (Linux `do_mount_setattr` keys on `path->mnt`, NOT a re-derived
/// dentry — same lesson as [`remount_flags_by_id`]). Compatibility entry point
/// into the single transaction owned by [`mnt_setattr_attached`]. # C: O(1)
pub fn mnt_setattr_by_id(mnt_id: u64, set: u64, clr: u64) -> KResult<()> {
    mnt_setattr_attached(mnt_id, set, clr, None, false)
}

/// [D52] `mount_setattr(2)` with `AT_RECURSIVE`: apply `set`/`clr` across the
/// subtree rooted at `top_id`. Compatibility entry point into the same
/// prepare/commit transaction as the syscall path. # C: O(N_subtree)
pub fn mnt_setattr_tree_by_id(top_id: u64, set: u64, clr: u64) -> KResult<()> {
    mnt_setattr_attached(top_id, set, clr, None, true)
}

/// Linux `__mnt_is_readonly`: `(mnt_flags & MNT_READONLY) ||
/// sb_rdonly(mnt_sb)`. BOTH halves matter — `mount -o ro` on a fresh mount sets
/// the per-mount bit, while a read-only superblock (a RO-mounted backing device,
/// a failed-journal ext4) makes every mount over it read-only regardless.
/// # C: O(1)
pub fn mnt_is_readonly(m: &Mount) -> bool {
    (m.flags.load(Ordering::Acquire) & MNT_RDONLY) != 0 || m.sb().is_readonly()
}

/// Admit filesystem mutation before inode locks, holding both freeze and
/// mount-remount protection until `mnt_drop_write`. # C: O(1) or sleeps
pub fn mnt_want_write(m: &Mount) -> KResult<()> {
    if !m.sb().sb_start_write() { return Err(VfsError::Erofs); }
    if let Err(error) = mnt_get_write_access(m) {
        m.sb().sb_end_write();
        return Err(error);
    }
    Ok(())
}

/// `mnt_drop_write` (Linux): end a write begun by `mnt_want_write`. # C: O(1)
pub fn mnt_drop_write(m: &Mount) {
    mnt_put_write_access(m);
    m.sb().sb_end_write();
}

/// Scoped mount mutation admission, released on every return path.
pub struct MountWriteGuard(Option<MountPin>);

impl MountWriteGuard {
    /// Original attachment retained throughout this write admission. # C: O(1)
    pub fn mount_pin(&self) -> Option<&MountPin> { self.0.as_ref() }

    /// Filesystem pinned by this mutation's mount. # C: O(1)
    pub fn superblock(&self) -> Option<&SuperBlock> {
        self.0.as_ref().map(|pin| pin.mount().sb().as_ref())
    }
}

impl Drop for MountWriteGuard {
    fn drop(&mut self) { if let Some(m) = self.0.take() { mnt_drop_write(m.mount()); } }
}

/// Hold the resolved mount across a namespace mutation. Anonymous paths have
/// no mount; a vanished concrete mount is an error. # C: O(log N) or sleeps
pub fn mount_write_guard(mnt_id: u64) -> KResult<MountWriteGuard> {
    if mnt_id == 0 { return Ok(MountWriteGuard(None)); }
    let m = MountPin::by_id(mnt_id).ok_or(VfsError::Enodev)?;
    mount_write_guard_pin(Some(m))
}

pub(crate) fn mount_write_guard_pin(pin: Option<MountPin>) -> KResult<MountWriteGuard> {
    if let Some(m) = &pin { mnt_want_write(m.mount())?; }
    Ok(MountWriteGuard(pin))
}

/// `check_mnt`: true iff mount `m` belongs to the
/// CALLER's mount namespace. The uniform guard that keeps a by-id / by-fd /
/// resolved mount handle from operating across a namespace boundary — every
/// mount-tree op handed a mount the caller did not freshly resolve in its own
/// ns must gate on it before acting. # C: O(1)
pub fn check_mnt(m: &Mount) -> bool {
    let namespace = current_namespace();
    m.namespace_id() == namespace.id()
}

/// Root inode of the mount rooted EXACTLY at mountpoint dentry `d`. # C: O(log N)
pub fn mount_root_at(d: &Arc<Dentry>) -> Option<InodeRef> {
    if is_ns_root_dentry(d) { return None; }
    let m = mount_at_path_exact(d)?;
    // [D5] `mnt_root` (the mounted-fs root DENTRY) is the single source of
    // truth: its inode IS the bind-root inode stamped as `s_root->d_inode`.
    m.mnt_root().and_then(|r| r.inode())
}

/// Root inode of a concrete mount id (the path walk's crossing primitive).
/// # C: O(log N)
pub fn root_for_mount_id(mnt_id: u64) -> Option<InodeRef> {
    let m = mount_by_id(mnt_id)?;
    // [D5] derive from `mnt_root` (see `mount_root_at`).
    m.mnt_root().and_then(|r| r.inode())
}

/// The mounted fs's ROOT DENTRY for `mnt_id` (Linux `mnt->mnt_root`). The
/// namei keystone primitive. # C: O(log N)
pub fn root_dentry_for_mount_id(mnt_id: u64) -> Option<Arc<Dentry>> {
    mount_by_id(mnt_id)?.mnt_root()
}

/// The mountpoint dentry `mnt_id` is attached on, plus its parent mount id
/// (Linux `mnt->mnt_mountpoint` + `mnt->mnt_parent`). The `..`-across-a-mount
/// primitive. `None` for a namespace root mount. # C: O(log N)
pub fn mountpoint_of(mnt_id: u64) -> Option<(Arc<Dentry>, u64)> {
    let m = mount_by_id(mnt_id)?;
    Some((m.mountpoint()?, m.parent_id.load(Ordering::Acquire)))
}

/// The mountpoint dentry of the mount whose `s_root` is the dentry at raw
/// pointer `d` (Linux `prepend_path` mount bridge). # C: O(N_mounts)
pub fn mountpoint_for_root_ptr(d: *const Dentry) -> Option<Arc<Dentry>> {
    let namespace = current_namespace();
    let ns = namespace.id();
    let t = MOUNTS.lock();
    let mut found: Option<Arc<Mount>> = None;
    for m in t.values() {
        if m.sb.s_root().map(|r| Arc::as_ptr(&r) == d).unwrap_or(false) {
            if m.namespace_id() == ns { found = Some(m.clone()); break; }
            if found.is_none() { found = Some(m.clone()); }
        }
    }
    drop(t);
    found.and_then(|m| m.mountpoint())
}

/// Snapshot the caller's mount-namespace view (for /proc mounts + mountinfo).
/// # C: O(N_mounts)
pub fn snapshot() -> Vec<Arc<Mount>> {
    let namespace = current_namespace();
    mounts_in_ns(namespace.id())
}

/// Snapshot an explicit mount namespace (for `/proc/<pid>/mountinfo`). # C: O(N_mounts)
pub fn snapshot_ns_view(ns: u64) -> Vec<Arc<Mount>> {
    mounts_in_ns(ns)
}

/// Snapshot ALL mounts regardless of namespace (kernel-internal audits).
/// # C: O(N_mounts)
pub fn snapshot_all() -> Vec<Arc<Mount>> { all_mounts() }
