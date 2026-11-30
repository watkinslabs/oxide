//! Mounts that exist but are in nobody's tree — Linux's ANONYMOUS mount
//! namespace (`alloc_mnt_ns(.., anon=true)`, `anon_ns_root`, `dissolve_on_fput`).
//!
//! `fsmount(2)` has to produce a mount before anyone has said where it goes.
//! The reference does this by creating a real `vfsmount` and putting it in an
//! anonymous namespace: the mount is real in every respect — its own id, its
//! own superblock, its own root — and is simply not in any task's namespace, so
//! no path walk can reach it and `listmount` of a task's namespace cannot see
//! it. `move_mount(2)` later moves it out of that namespace into a real tree;
//! closing the fd first dissolves it instead.
//!
//! The alternative this replaces was to carry `(sb, root)` on the fd and mint a
//! mount only at `move_mount` time. That made the fd not a mount: no id, no
//! mount object, nothing for `statmount` to answer about, and nothing to
//! dissolve if the fd was dropped.

extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::dentry::Dentry;
use crate::ActiveSuper;
use crate::types::KResult;
use crate::{mntns, VfsError};

// `mount/model.rs` is `include!`d into the parent module, so its items live in
// `super` rather than behind a `model::` path.
use super::{mounts_publish_anon, mounts_unpublish_anon, new_mount_for_anon, Mount, NEXT_MNT_ID};

/// Create a real mount for `sb` in a fresh anonymous namespace (Linux
/// `vfs_create_mount` + `alloc_mnt_ns(anon)` + `mnt_add_to_ns`).
///
/// The mount is its namespace's root and its own parent, exactly as a namespace
/// root is: it has no mountpoint, because it is not mounted ON anything yet.
/// # C: O(log N)
pub fn create_anon_mount(sb: ActiveSuper, mnt_flags: u64, lock_flags: u32,
    idmap: Option<Arc<crate::idmap::Idmap>>) -> KResult<Arc<Mount>>
{
    create_anon_mount_with_source(sb, mnt_flags, lock_flags, idmap, None)
}

/// Create a real mount for `sb` inside a fresh NAMED mount namespace — the
/// namespace `fsmount(FSMOUNT_NAMESPACE)` hands back a descriptor for.
///
/// A thin naming of [`super::create_new_namespace`], which owns the whole shape
/// (root copy, placement, propagation, freezing) so `fsmount` and `open_tree`
/// cannot build two different namespaces. The namespace comes back with the
/// mount because the CALLER has to hold it: unlike the anonymous form, nothing
/// inside retains it, and its teardown is what reaps the mounts.
/// # C: O(log N)
pub fn create_ns_mount(sb: ActiveSuper, mnt_flags: u64, lock_flags: u32,
    idmap: Option<Arc<crate::idmap::Idmap>>)
    -> KResult<(Arc<Mount>, mntns::MntNamespaceRef)>
{
    super::create_new_namespace(super::NsMountSource::NewSuperblock {
        sb, mnt_flags, lock_flags, idmap, source: None,
    })
}

/// Create a detached mount carrying its filesystem-context source. # C: O(log N)
pub fn create_anon_mount_with_source(sb: ActiveSuper, mnt_flags: u64, lock_flags: u32,
    idmap: Option<Arc<crate::idmap::Idmap>>, source: Option<Arc<str>>) -> KResult<Arc<Mount>>
{
    // The namespace is owned by the caller's user namespace, as the reference's
    // `alloc_mnt_ns(current->nsproxy->mnt_ns->user_ns, …)` is.
    let owner = mntns::current_namespace().owner_user_namespace();
    let ns = mntns::allocate_anon(owner).map_err(|_| VfsError::Enomem)?;
    let mnt_id = NEXT_MNT_ID.fetch_add(1, Ordering::Relaxed);
    let m = new_mount_for_anon(sb, String::from("/"), mnt_id, ns.id(), source);
    if mnt_flags != 0 { m.flags.store(mnt_flags & super::MNT_OPTION_MASK, Ordering::Release); }
    if lock_flags != 0 { m.set_internal_flag(lock_flags); }
    if let Some(map) = idmap { m.install_idmap(map); }
    {
        let _writer = super::MOUNT_WRITE.lock();
        mntns::ns_set_root(ns.id(), mnt_id);
        ns.initialize_root_mount();
        *m.anon_ns.lock() = Some(Arc::clone(&ns));
        mounts_publish_anon(Arc::clone(&m));
    }
    Ok(m)
}

/// Linux `anon_ns_root()`: is `m` still the root of an anonymous namespace?
///
/// False the moment `move_mount` has taken it into a real tree, which is what
/// makes dissolve-on-close safe to call unconditionally from the fd's teardown.
/// # C: O(log N)
pub fn anon_ns_root(m: &Mount) -> bool {
    let ns_id = m.namespace_id();
    let Some(ns) = mntns::ns_by_id(ns_id) else { return false };
    ns.is_anon() && ns.root.load(Ordering::Acquire) == m.mnt_id
}

/// Linux `dissolve_on_fput()`: the fd that held an anonymous mount is going
/// away without anyone having moved it, so the mount and its namespace go too.
/// A mount that has since been grafted is left alone — it is somebody's now.
/// # C: O(log N)
pub fn dissolve_anon(m: &Arc<Mount>) {
    let mut detached = alloc::vec::Vec::new();
    let namespace = {
        let _writer = super::MOUNT_WRITE.lock();
        if !anon_ns_root(m) { return; }
        let namespace = m.anon_ns.lock().as_ref().cloned().expect("anonymous namespace owner");
        let mut nodes = super::subtree_ids(namespace.id(), m.mnt_id).into_iter()
            .filter_map(super::mount_by_id).collect::<alloc::vec::Vec<_>>();
        nodes.reverse();
        for node in nodes { if super::detach::unlink_mount(&node, namespace.id()) { detached.push(node); } }
        namespace.detach_mounts(detached.len() as u64);
        mntns::ns_set_root(namespace.id(), 0);
        m.anon_ns.lock().take();
        namespace
    };
    mntns::bump_gen(namespace.id());
    for mount in &detached { super::detach::release_detached(mount); }
    drop(namespace);
}

/// Move an anonymous mount out of its namespace and into the caller's tree at
/// `mp` (Linux `do_move_mount` with an anonymous source: `attach_recursive_mnt`
/// re-parents the mount and the anonymous namespace is left empty and freed).
///
/// This is what `move_mount(2)` does with an `fsmount(2)` fd. The mount object
/// is the SAME one the fd has been referring to all along — same id, same
/// superblock — so a `statmount` taken before the move and one taken after name
/// one mount, which is the property that makes the id meaningful.
/// # C: O(log N)
pub fn graft_anon_mount_at(m: &Arc<Mount>, mp: Arc<Dentry>, dest_base_mnt: u64) -> KResult<()> {
    let namespace = mntns::current_namespace();
    let ns = namespace.id();
    let parent_id = if dest_base_mnt != 0 { dest_base_mnt } else { super::parent_by_dentry(ns, &mp) };
    let parent = super::mount_by_id(parent_id).ok_or(VfsError::Einval)?;
    let source_root = m.mnt_root().ok_or(VfsError::Einval)?;
    if source_root.inode().map(|inode| inode.file_type() == crate::FileType::Directory)
        != mp.inode().map(|inode| inode.file_type() == crate::FileType::Directory) { return Err(VfsError::Einval); }
    let mut nodes = alloc::vec::Vec::new();
    let previous = {
        let _writer = super::MOUNT_WRITE.lock();
        if !anon_ns_root(m) || parent.namespace_id() != ns || parent.is_detached() { return Err(VfsError::Einval); }
        let source_ns = m.namespace_id();
        nodes.extend(super::subtree_ids(source_ns, m.mnt_id).into_iter().filter_map(super::mount_by_id));
        if nodes.is_empty() { return Err(VfsError::Einval); }
        // One admission for the entire tree, before source ownership changes.
        let reservation = mntns::MountReservation::reserve(&namespace, nodes.len() as u64)?;
        for node in &nodes { mounts_unpublish_anon(node.mnt_id); }
        mntns::ns_set_root(source_ns, 0);
        for node in &nodes { node.rebind_namespace(&namespace); }
        *m.mountpoint.lock() = Some(mp.clone());
        *m.rendered_path.lock() = super::render_under(parent_id, &mp);
        m.parent_id.store(parent_id, Ordering::Release);
        *m.mnt_mp.lock() = Some(super::get_mountpoint(&mp));
        *m.mnt_parent.lock() = Arc::downgrade(&parent);
        parent.mnt_mounts.lock().push(Arc::clone(m));
        for node in &nodes { mounts_publish_anon(node.clone()); }
        super::hash_insert(parent_id, super::dptr(&mp), m.mnt_id);
        super::rerender_subtree(ns, m.mnt_id);
        reservation.commit();
        let previous = m.anon_ns.lock().take().expect("anonymous mount owns its namespace");
        previous.detach_mounts(nodes.len() as u64);
        previous
    };
    drop(previous);
    mntns::bump_gen(ns);
    Ok(())
}
