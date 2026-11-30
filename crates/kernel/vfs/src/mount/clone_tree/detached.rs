// Detached mount trees are owned by the open file until publication or close.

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

/// Check namespace membership and whether a copy would expose a locked submount.
/// # C: O(children)
pub fn may_clone_mount_tree(src: &Arc<Mount>, base: &Arc<Dentry>, recursive: bool) -> KResult<()> {
    if Propagation::from_u8(src.propagation.load(Ordering::Acquire)) == Propagation::Unbindable {
        return Err(VfsError::Einval);
    }
    if !check_mnt(src) { return Err(VfsError::Einval); }
    if !recursive && locked::has_locked_children(src, base) { return Err(VfsError::Einval); }
    Ok(())
}

/// Acquire private clones of a live mount and its requested descendants.
/// Closing an uncommitted tree releases each clone. # C: O(subtree × depth)
pub fn clone_mount_tree(src: &Arc<Mount>, recursive: bool) -> KResult<DetachedMountTree> {
    let namespace = current_namespace();
    let ns = namespace.id();
    let Some(base_mp) = src.mountpoint().or_else(global_root) else {
        // No base dentry (degenerate): root-only clone with empty rel.
        return Ok(DetachedMountTree { _source: namespace, nodes: alloc::vec![CloneNode {
            m: clone_mnt(src, CloneType::Private, 0, src, ns).ok_or(VfsError::Einval)?, rel: String::new(), mp: None }] });
    };
    let mut nodes = copy_tree(src, &base_mp, CloneType::Private, 0, src, ns, true, None);
    if !recursive && nodes.len() > 1 {
        // Root-only: drop (and release) the children copy_tree cloned.
        let extra = nodes.split_off(1);
        for n in extra.iter() { release_clone(&n.m); }
    }
    if nodes.is_empty() { return Err(VfsError::Einval); }
    Ok(DetachedMountTree { _source: namespace, nodes })
}

impl Drop for DetachedMountTree {
    fn drop(&mut self) {
        for node in &self.nodes { release_clone(&node.m); }
    }
}

/// Publish the detached tree at the destination mountpoint and return the
/// number of mounts attached. # C: O(nodes × depth)
pub fn commit_tree_hashonly(tree: DetachedMountTree, dest_base: &Arc<Dentry>) -> usize {
    commit_tree_hashonly_at(tree, dest_base, 0)
}

/// As [`commit_tree_hashonly`] but caller supplies the mount that owns
/// `dest_base`. Required for bind-shared dentries where parent-by-dentry is
/// ambiguous. # C: O(N × depth)
pub fn commit_tree_hashonly_at(mut tree: DetachedMountTree, dest_base: &Arc<Dentry>, dest_base_mnt: u64) -> usize {
    let namespace = current_namespace();
    let ns = namespace.id();
    let mut committed = 0usize;
    let mut dead: Vec<String> = Vec::new();
    // Published ancestors provide the parent mount and root for each descendant.
    let mut placed: Vec<(String, u64, Arc<Dentry>)> = Vec::new();
    let nodes = core::mem::take(&mut tree.nodes);
    'node: for node in nodes.into_iter() {
        let CloneNode { m, rel, mp } = node;
        for d in dead.iter() {
            if rel.starts_with(d.as_str()) { release_clone(&m); continue 'node; }
        }
        let (parent_id, mp_d) = if rel.is_empty() {
            let base_mnt = if dest_base_mnt != 0 { dest_base_mnt } else { parent_by_dentry(ns, dest_base) };
            (base_mnt, dest_base.clone())
        } else {
            // Deepest committed ancestor (longest `rel` that is a path-prefix).
            let chosen = placed.iter()
                .filter(|p| p.0.is_empty()
                    || { let mut s = p.0.clone(); s.push('/'); rel.starts_with(&s) })
                .max_by_key(|p| p.0.len())
                .map(|p| (p.0.clone(), p.1, p.2.clone()));
            let Some((p_rel, p_id, p_root)) = chosen else {
                mark_dead(&mut dead, &rel); release_clone(&m); continue;
            };
            // Clones share the source dentry when one was recorded.
            let placed_d = mp.clone().or_else(|| {
                let sub = rel[p_rel.len()..].trim_start_matches('/');
                descend_nocross(&p_root, sub)
            });
            match placed_d {
                Some(d) => (p_id, d),
                None => { mark_dead(&mut dead, &rel); release_clone(&m); continue; }
            }
        };
        // RESERVE before any visible state (Linux `count_mounts`).
        let reservation = match mntns::MountReservation::reserve(&namespace, 1) {
            Ok(reservation) => reservation,
            Err(_) => { mark_dead(&mut dead, &rel); release_clone(&m); continue; }
        };
        m.rebind_namespace(&namespace);
        // Publish the hash entry and its tree links together after the path walk.
        {
            let _w = MOUNT_WRITE.lock();
            *m.mountpoint.lock() = Some(mp_d.clone());
            *m.rendered_path.lock() = abs_string(&mp_d);
            m.parent_id.store(parent_id, Ordering::Release);
            *m.mnt_mp.lock() = Some(get_mountpoint(&mp_d));
            if let Some(p) = mount_by_id(parent_id) {
                *m.mnt_parent.lock() = Arc::downgrade(&p);
                p.mnt_mounts.lock().push(m.clone());
            }
            mounts_publish(m.clone());
            hash_insert(parent_id, dptr(&mp_d), m.mnt_id);
            reservation.commit();
        }
        #[cfg(feature = "debug-mnt")]
        mntcreate_log("commit_hashonly", m.mnt_id, parent_id, Some(&mp_d), m.mnt_root().as_ref(), Some(&m.sb));
        let mroot = m.mnt_root().unwrap_or_else(|| mp_d.clone());
        placed.push((rel, m.mnt_id, mroot));
        committed += 1;
    }
    if committed > 0 { mntns::bump_gen(ns); }
    committed
}
