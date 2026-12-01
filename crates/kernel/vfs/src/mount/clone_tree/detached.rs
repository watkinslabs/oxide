// Detached clones share the ordinary anonymous mount/file lifetime owner.

/// Admission for a walked root, before acquiring cloned filesystem ownership.
pub fn may_clone_mount_tree(src: &Arc<Mount>, base: &Arc<Dentry>, recursive: bool) -> KResult<()> {
    if is_unbindable(src) || !check_mnt(src) { return Err(VfsError::Einval); }
    if !recursive && locked::has_locked_children(src, base) { return Err(VfsError::Einval); }
    Ok(())
}

struct PreparedClones(Vec<(Arc<Mount>, Option<usize>, Option<Arc<Dentry>>, String)>);
impl Drop for PreparedClones {
    fn drop(&mut self) { for (mount, _, _, _) in &self.0 { release_clone(mount); } }
}

/// Clone a whole mount root. Walked-subdirectory callers use the explicit-root entry.
pub fn clone_mount_tree(src: &Arc<Mount>, recursive: bool) -> KResult<DetachedMountTree> {
    let base = src.mnt_root().ok_or(VfsError::Einval)?;
    clone_mount_tree_at(src, &base, recursive)
}

/// Prepare every clone against one walked root, then publish it in an
/// independent anonymous namespace. Preparation failure releases all clones.
pub fn clone_mount_tree_at(src: &Arc<Mount>, base: &Arc<Dentry>, recursive: bool) -> KResult<DetachedMountTree> {
    may_clone_mount_tree(src, base, recursive)?;
    let owner = current_namespace().owner_user_namespace();
    let namespace = mntns::allocate_anon(owner).map_err(|_| VfsError::Enomem)?;
    // Capture only structural references while holding the writer. No lookup,
    // filesystem release or clone allocation runs under this lock.
    let mut selected = alloc::vec![(src.clone(), None, None, String::new())];
    if recursive {
        let _writer = MOUNT_WRITE.lock();
        let mut index = 0;
        while index < selected.len() {
            let parent = selected[index].0.clone();
            let parent_root = if index == 0 { base.clone() } else { parent.mnt_root().ok_or(VfsError::Einval)? };
            for child in parent.mnt_mounts.lock().iter() {
                if is_unbindable(child) { continue; }
                let mp = child.mountpoint().ok_or(VfsError::Einval)?;
                let Some(segment) = plain_rel_under(&mp, &parent_root) else { continue; };
                let rel = if selected[index].3.is_empty() { alloc::format!("/{}", segment.trim_start_matches('/')) }
                    else { alloc::format!("{}/{}", selected[index].3, segment.trim_start_matches('/')) };
                selected.push((child.clone(), Some(index), Some(mp), rel));
            }
            index += 1;
        }
    }
    let mut prepared = PreparedClones(Vec::new());
    for (source, parent, mp, rel) in &selected {
        let clone = clone_mnt(source, CloneType::Private, 0, src, namespace.id()).ok_or(VfsError::Einval)?;
        prepared.0.push((clone, *parent, mp.clone(), rel.clone()));
    }
    let root = prepared.0[0].0.clone();
    let old_root = root.mnt_root.lock().replace(crate::dcache::dget(base));
    if let Some(old) = old_root { crate::dcache::dput(old); }
    let reservation = mntns::MountReservation::reserve(&namespace, prepared.0.len() as u64)?;
    {
        let _writer = MOUNT_WRITE.lock();
        for (index, (mount, parent, mp, rel)) in prepared.0.iter().enumerate() {
            if let Some(parent) = parent {
                let parent = &prepared.0[*parent].0;
                let mp = mp.as_ref().expect("captured child mountpoint");
                *mount.mountpoint.lock() = Some(mp.clone());
                mount.parent_id.store(parent.mnt_id, Ordering::Release);
                *mount.mnt_parent.lock() = Arc::downgrade(parent);
                *mount.mnt_mp.lock() = Some(get_mountpoint(mp));
                parent.mnt_mounts.lock().push(mount.clone());
                hash_insert(parent.mnt_id, dptr(mp), mount.mnt_id);
            } else {
                debug_assert_eq!(index, 0);
                mount.parent_id.store(mount.mnt_id, Ordering::Release);
                *mount.mnt_parent.lock() = Arc::downgrade(mount);
                *mount.anon_ns.lock() = Some(namespace.clone());
            }
            *mount.rendered_path.lock() = if rel.is_empty() { String::from("/") } else { rel.clone() };
            mounts_publish(mount.clone());
        }
        mntns::ns_set_root(namespace.id(), root.mnt_id);
        reservation.commit();
    }
    prepared.0.clear();
    Ok(DetachedMountTree { root: Some(root) })
}

impl Drop for DetachedMountTree {
    fn drop(&mut self) { if let Some(root) = &self.root { dissolve_anon(root); } }
}

/// Graft retains the source owner on every error and preserves the real errno.
pub fn commit_tree_hashonly(tree: &DetachedMountTree, dest_base: &Arc<Dentry>) -> KResult<usize> {
    commit_tree_hashonly_at(tree, dest_base, 0)
}
pub fn commit_tree_hashonly_at(tree: &DetachedMountTree, dest_base: &Arc<Dentry>, dest_base_mnt: u64) -> KResult<usize> {
    let count = tree.len();
    graft_anon_mount_at(tree.root_mount(), dest_base.clone(), dest_base_mnt)?;
    Ok(count)
}

/// Resolve a descendant mountpoint inside the parent clone's filesystem.
/// Each component uses its dentry and stays on that filesystem. # C: O(components)
fn descend_nocross(base: &Arc<Dentry>, rel: &str) -> Option<Arc<Dentry>> {
    let mut cur = base.clone();
    for comp in rel.split('/').filter(|c| !c.is_empty()) {
        let inode = cur.inode()?;
        let child = match crate::dcache::d_lookup(&cur, comp) {
            Some(d) if !d.is_negative() => d,
            _ => { let ci = inode.lookup(comp).ok()?; crate::dcache::d_add(&cur, comp, ci) }
        };
        cur = child;
    }
    Some(cur)
}
