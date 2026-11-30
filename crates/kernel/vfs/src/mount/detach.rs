//! Umount / detach machinery (`docs/16§6`): the tear-down entry points —
//! `umount(2)` (`unregister`), `d_invalidate` cover-dentry detach across all
//! namespaces (`detach_mounts_on`), and the subtree + propagate_umount path
//! (`unregister_top`). Split out of `mount.rs` to hold the line cap; all parent
//! state reached via `super::`. PURE MOVE — no behavior change, public surface
//! stays `vfs::mount::*`.

use super::*;
use super::propagation::peer_mirrors;

/// Unlink one published mount under MOUNT_WRITE. The successful caller owns
/// its structural reference until release outside the writer lock.
/// # C: O(siblings)
pub(super) fn unlink_mount(m: &Arc<Mount>, ns: u64) -> bool {
    let id = m.mnt_id;
    if m.namespace_id() != ns || !super::MOUNTS.lock().contains_key(&id) { return false; }
    // Transfer the namespace's structural reference to release_detached.
    let parent = m.parent_id.load(Ordering::Acquire);
    if let Some(d) = m.mountpoint() { super::hash_remove(parent, super::dptr(&d), id); }
    super::unlink_from_parent(m);
    if let Some(o) = m.mnt_mp.lock().take() { put_mountpoint(&o); }
    super::mounts_unpublish(id);
    m.mark_detached();
    true
}

pub(super) fn release_detached(m: &Arc<Mount>) {
    super::mnt_expire_remove_any(m.mnt_id);
    super::mntput(m);
}

/// Detach one mount and publish one change to its namespace. # C: O(siblings)
pub(super) fn detach_one(m: &Arc<Mount>) -> bool {
    let ns = m.namespace_id();
    let namespace = mntns::ns_by_id(ns);
    {
        let _writer = super::MOUNT_WRITE.lock();
        if !unlink_mount(m, ns) { return false; }
        if let Some(namespace) = &namespace { namespace.detach_mounts(1); }
    }
    mntns::bump_gen(ns);
    release_detached(m);
    true
}

/// Detach a tree in one namespace change. Per-mount notifications accompany
/// each unlink. Final mntput may sleep and follows publication of the tree.
/// # C: O(mounts × siblings)
pub(super) fn detach_tree(ns: u64, mut mounts: Vec<Arc<Mount>>) -> usize {
    let mut count = 0;
    let namespace = mntns::ns_by_id(ns);
    {
        let _writer = super::MOUNT_WRITE.lock();
        // Keep every snapshot reference alive until the writer lock is released.
        for i in 0..mounts.len() {
            if unlink_mount(&mounts[i], ns) {
                mounts.swap(count, i);
                count += 1;
            }
        }
        if let Some(namespace) = &namespace { namespace.detach_mounts(count as u64); }
    }
    if count != 0 {
        mntns::bump_gen(ns);
        for m in &mounts[..count] { release_detached(m); }
    }
    count
}

/// [`detach_one`] plus Linux's `UMOUNT_PROPAGATE`: the mirror copy of `m` under
/// every propagation target of its parent goes with it. Returns the count
/// detached, `m` included. # C: O(N_targets × depth)
pub(super) fn detach_with_propagation(m: &Arc<Mount>) -> usize {
    let mut n = 0;
    for mirror in peer_mirrors(m) { n += usize::from(detach_one(&mirror)); }
    n + usize::from(detach_one(m))
}

/// `umount`: remove the mount rooted exactly at mountpoint dentry `d`.
/// Returns the count removed. # C: O(log N)
pub fn unregister(d: &Arc<Dentry>) -> usize {
    let namespace = current_namespace();
    let ns = namespace.id();
    let Some(target) = mount_exact_at(ns, d) else { return 0; };
    unregister_mount(target)
}

fn unregister_mount(target: Arc<Mount>) -> usize {
    // A kernel-side user holding a file open on this filesystem (process
    // accounting) must let go BEFORE the structural removal, or its reference
    // outlives the mount it was taken on. Runs with no mount lock held.
    crate::sb_pin::kill_sb_pins(crate::sb_pin::sb_key(&target.sb));
    usize::from(detach_one(&target))
}

/// Detach EVERY mount whose mountpoint dentry == `d` (pointer identity), in
/// ALL namespaces (Linux `detach_mounts`): invoked from `d_invalidate` when the
/// covered dentry is going away, so any mount(s) overmounting it must be torn
/// down regardless of ns. Cleans crossing/hash/parent-link and `put_super`s the
/// last user of each SB exactly like `unregister`. Returns count removed.
/// # C: O(N_mounts)
pub(crate) fn detach_mounts_on(d: &Arc<Dentry>) -> usize {
    let dp = super::dptr(d);
    let victims: Vec<Arc<Mount>> = super::MOUNTS.lock().values()
        .filter(|m| m.mountpoint().map(|mp| super::dptr(&mp) == dp).unwrap_or(false))
        .cloned().collect();
    let mut removed = 0;
    for m in victims.iter() { removed += usize::from(detach_one(m)); }
    removed
}

/// Like [`super::descend`] but resolves to the MOUNTPOINT dentry of `rel`'s
/// final component WITHOUT crossing a mount attached there — intermediate
/// components still cross. propagate_umount needs the mirror's mountpoint (so
/// [`unregister`] → `mount_exact_at` finds the mirror mount); a plain `descend`
/// would cross INTO the now-present mirror and return its root, which is not a
/// mountpoint. `rel` empty ⇒ `base`. # C: O(components)
/// Resolve absolute `abs` to the MOUNTPOINT dentry of its final component (the
/// dentry a mount is grafted AT) WITHOUT crossing into a mount attached there.
/// `pivot_root(2)`'s new_root needs this: a plain path resolve crosses INTO the
/// mount and yields its ROOT dentry — which is ambiguous for a bind (shares the
/// source's root dentry) and which `mount_exact_at` (keyed by MOUNTPOINT dentry)
/// cannot match, so pivot_root wrongly EINVAL'd "new_root not a mount root" and
/// every service using mount-namespacing (ProtectSystem=, etc.) failed to start.
/// # C: O(components)
pub fn mountpoint_dentry_of(abs: &str) -> Option<Arc<Dentry>> {
    let base = global_root()?;
    descend_mountpoint(&base, abs.trim_start_matches('/'))
}

pub(super) fn descend_mountpoint(base: &Arc<Dentry>, rel: &str) -> Option<Arc<Dentry>> {
    let comps: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    let Some((last, parents)) = comps.split_last() else { return Some(base.clone()); };
    let parent = if parents.is_empty() { base.clone() }
                 else { super::descend(base, &parents.join("/"))? };
    let pinode = parent.inode()?;
    match crate::dcache::d_lookup(&parent, last) {
        Some(d) if !d.is_negative() => Some(d),
        _ => { let ci = pinode.lookup(last).ok()?; Some(crate::dcache::d_add(&parent, last, ci)) }
    }
}

/// Detach the top mount at dentry `d`; with `detach_subtree`, also its
/// transitive children. Also propagates the umount to the parent's
/// propagation targets (Linux `propagate_umount`). # C: O(N_mounts)
pub fn unregister_top(d: &Arc<Dentry>, detach_subtree: bool) -> usize {
    let namespace = current_namespace();
    let ns = namespace.id();
    let Some(top) = mount_exact_at(ns, d) else { return 0; };
    let top_id = top.mnt_id;
    if root_mount_id(ns) == Some(top_id) { return 0; }
    // [D11] A MNT_LOCKED mount cannot be unmounted on its own (Linux
    // `do_umount`: `mnt->mnt_flags & MNT_LOCKED` → -EINVAL): an unprivileged
    // userns must not detach a mount its parent pinned to hide an underlay.
    // Returning 0 (nothing removed) surfaces as EINVAL at the umount2 syscall.
    // A locked submount is still torn down when its PARENT subtree is removed
    // (the per-victim loop below does not re-check the lock).
    if top.is_locked() { return 0; }
    // propagate_umount: detach the mirror at every propagation target of the
    // parent before removing the primary (Linux unmounts propagated copies).
    for mirror in peer_mirrors(&top) { detach_one(&mirror); }
    let remove_ids: Vec<u64> = if detach_subtree { super::subtree_ids(ns, top_id) } else { alloc::vec![top_id] };
    let victims: Vec<Arc<Mount>> = remove_ids.iter().filter_map(|id| mount_by_id(*id)).collect();
    detach_tree(ns, victims)
}
