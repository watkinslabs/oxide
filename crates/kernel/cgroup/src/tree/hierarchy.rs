use alloc::string::{String, ToString};
use alloc::vec::Vec;

use vfs::VfsError;

use super::bpf_types::CgroupBpfAttachType;
use alloc::sync::Arc;

use super::controllers::{CORE_FILES, MEMORY, NONROOT_FILES, controller_files, ctrl_bit};
use super::types::{KResult, Node, ROOT, Tree};
use vfs::Ino;
use vfs::InodeRef;

impl Tree {
    /// Resolve a relative cgroup path ("" or "a/b/c") to a node id.
    /// # C: O(components · log n)
    pub fn resolve(&self, rel: &str) -> Option<u64> {
        let mut cur = ROOT;
        for comp in rel.split('/').filter(|s| !s.is_empty()) {
            cur = *self.nodes.get(&cur)?.children.get(comp)?;
        }
        Some(cur)
    }

    /// Absolute hierarchy path of a node (`/` for root, `/a/b` else).
    /// # C: O(depth · log n)
    pub fn path_of(&self, id: u64) -> String {
        let mut parts: Vec<&str> = Vec::new();
        let mut cur = id;
        while let Some(n) = self.nodes.get(&cur) {
            match n.parent {
                Some(p) => { parts.push(n.name.as_str()); cur = p; }
                None => break,
            }
        }
        if parts.is_empty() { return "/".to_string(); }
        parts.reverse();
        let mut out = String::new();
        for p in parts { out.push('/'); out.push_str(p); }
        out
    }

    /// Is `id` at or below the cgroup-namespace root at `root_path`?
    ///
    /// Linux asks `cgroup_is_descendant(cgrp, ns->root_cset->dfl_cgrp)`; the
    /// namespace root is a PATH here (`nscg::cgroup_ns`), so the same question
    /// is asked of the rendered path. Compared component-wise, never as a raw
    /// string prefix: `/foo` must not be read as containing `/foobar`.
    /// # C: O(depth · log n)
    pub fn is_under_path(&self, id: u64, root_path: &str) -> bool {
        if root_path == "/" { return true; }
        let p = self.path_of(id);
        if p == root_path { return true; }
        p.starts_with(root_path) && p.as_bytes().get(root_path.len()) == Some(&b'/')
    }

    /// Create child `name` under `parent`. Returns the new id +
    /// controllers available to it (= parent.subtree_control).
    /// # C: O(log n)
    pub fn create(&mut self, parent: u64, name: &str) -> KResult<(u64, u8)> {
        if name.is_empty() || name.contains('/') { return Err(VfsError::Einval); }
        let (avail, parent_memcg) = {
            let p = self.nodes.get(&parent).ok_or(VfsError::Enoent)?;
            if p.children.contains_key(name) { return Err(VfsError::Eexist); }
            (p.subtree_control, Arc::clone(&p.memcg))
        };
        let id = self.next_id;
        let ino = self.alloc_ino()?;
        self.next_id += 1;
        let node = Node::new(id, ino, name.to_string(), Some(parent), avail, Some(parent_memcg));
        if let Some(ix) = self.memcg_index { ix.publish(&node.memcg); }
        self.nodes.insert(id, node);
        self.nodes.get_mut(&parent).unwrap().children.insert(name.to_string(), id);
        for attach_type in CgroupBpfAttachType::ALL {
            self.rebuild_bpf_attach(id, attach_type);
        }
        Ok((id, avail))
    }

    /// Remove an empty leaf cgroup. A cgroup with hugetlb charges is moved to
    /// the offline/dying store: its directory disappears immediately, while
    /// the CSS and charge counters remain valid until the final uncharge.
    /// # C: O(log n)
    pub fn remove(&mut self, id: u64) -> KResult<()> {
        if id == ROOT { return Err(VfsError::Ebusy); }
        let (parent, name) = {
            let n = self.nodes.get(&id).ok_or(VfsError::Enoent)?;
            if !n.children.is_empty() || self.dying.values().any(|d| d.parent == Some(id))
                || !n.procs.is_empty() || n.threads != 0
                || n.fork_pins != 0
                || !n.memcg.set_offline() {
                return Err(VfsError::Ebusy);
            }
            (n.parent.unwrap(), n.name.clone())
        };
        self.nodes.get_mut(&parent).unwrap().children.remove(&name);
        if let Some(ix) = self.memcg_index { ix.unpublish(id); }
        let node = self.nodes.remove(&id).unwrap();
        if node.hugetlb.has_charges() { self.dying.insert(id, node); }
        Ok(())
    }

    /// Apply a `+ctrl -ctrl` write to subtree_control. Returns the
    /// new available-set for children so the caller can re-sync their
    /// interface files. EINVAL on an unknown controller or one not
    /// available here; ENOSPC if enabling a controller a child lacks.
    /// # C: O(tokens + children)
    pub fn write_subtree_control(&mut self, id: u64, buf: &str) -> KResult<u8> {
        let avail = self.nodes.get(&id).ok_or(VfsError::Enoent)?.avail;
        let mut set = self.nodes.get(&id).unwrap().subtree_control;
        for tok in buf.split_whitespace() {
            let (add, name) = match tok.as_bytes().first() {
                Some(b'+') => (true, &tok[1..]),
                Some(b'-') => (false, &tok[1..]),
                _ => return Err(VfsError::Einval),
            };
            let bit = ctrl_bit(name).ok_or(VfsError::Einval)?;
            if add {
                if avail & bit == 0 { return Err(VfsError::Enospc); }
                set |= bit;
            } else {
                set &= !bit;
            }
        }
        self.nodes.get_mut(&id).unwrap().subtree_control = set;
        let kids: Vec<u64> = self.nodes.get(&id).unwrap().children.values().copied().collect();
        for k in &kids {
            if let Some(c) = self.nodes.get_mut(k) {
                c.avail = set;
                c.memcg.set_enforced(set & MEMORY != 0);
            }
        }
        Ok(set)
    }

    /// Full ordered control-file set for an existing node: core files +
    /// (non-root only) kill/freeze + the available-controller files. This
    /// is the EXACT set the old devfs registration produced (CORE_FILES,
    /// then NONROOT_FILES when not root, then `controller_files(avail)`),
    /// so the synthesized inode surface matches byte-for-byte.
    /// # C: O(controllers)
    pub fn node_files(&self, id: u64) -> Vec<&'static str> {
        let n = match self.nodes.get(&id) { Some(n) => n, None => return Vec::new() };
        let mut v: Vec<&'static str> = Vec::new();
        v.extend_from_slice(CORE_FILES);
        if id != ROOT { v.extend_from_slice(NONROOT_FILES); }
        v.extend(controller_files(n.avail));
        v.extend_from_slice(self.hugetlb_files(id));
        v
    }

    /// True iff `name` is one of this node's control files.
    /// # C: O(controllers)
    pub fn has_file(&self, id: u64, name: &str) -> bool {
        self.node_files(id).iter().any(|f| *f == name)
    }

    /// Child node id for `name` under `id`, if it exists.
    /// # C: O(log n)
    pub fn child_id(&self, id: u64, name: &str) -> Option<u64> {
        self.nodes.get(&id)?.children.get(name).copied()
    }

    /// True iff `id` names a live node. The existence test a decoded file
    /// handle needs: an id no longer in the hierarchy is `ESTALE`, not an
    /// inode synthesized for a cgroup that was removed. # C: O(log n)
    pub fn contains(&self, id: u64) -> bool { self.nodes.contains_key(&id) }

    /// Directory inode owned by cgroup `id`. # C: O(log n)
    pub fn dir_ino(&self, id: u64) -> Option<Ino> { self.nodes.get(&id).map(|n| n.dir_ino) }

    /// Control-file inode owned by `(id, name)`.  The hierarchy assigns an
    /// identity only to a live file node, retaining it across synthesized VFS
    /// inodes. # C: O(log n)
    pub fn file_ino(&mut self, id: u64, name: &str) -> KResult<Ino> {
        if !self.has_file(id, name) { return Err(VfsError::Enoent); }
        if let Some(ino) = self.nodes.get(&id).and_then(|n| n.file_inos.get(name)).copied() {
            return Ok(ino);
        }
        let ino = self.alloc_ino()?;
        self.nodes.get_mut(&id).ok_or(VfsError::Enoent)?.file_inos.insert(name.to_string(), ino);
        Ok(ino)
    }

    /// Canonical materialized control-file inode, if one exists. # C: O(log n)
    pub fn file_object(&self, id: u64, name: &str) -> Option<InodeRef> {
        self.nodes.get(&id)?.file_objects.get(name).cloned()
    }

    /// Publish one canonical control-file inode; a racing publisher reuses the
    /// winner so permission and security state have one owner. # C: O(log n)
    pub fn publish_file_object(&mut self, id: u64, name: &str, inode: InodeRef)
        -> KResult<InodeRef> {
        let n = self.nodes.get_mut(&id).ok_or(VfsError::Enoent)?;
        Ok(n.file_objects.entry(name.to_string()).or_insert(inode).clone())
    }

    /// Live cgroup node addressed by `ino`, if any. # C: O(nodes · files)
    pub fn ino_target(&self, ino: Ino) -> Option<(u64, Option<String>)> {
        for (id, n) in &self.nodes {
            if n.dir_ino == ino { return Some((*id, None)); }
            if let Some((name, _)) = n.file_inos.iter().find(|(_, nino)| **nino == ino) {
                if self.has_file(*id, name) { return Some((*id, Some(name.clone()))); }
            }
        }
        None
    }

    fn alloc_ino(&mut self) -> KResult<Ino> {
        let ino = self.next_ino;
        self.next_ino = self.next_ino.checked_add(1).ok_or(VfsError::Enospc)?;
        Ok(ino)
    }

    /// Parent node id of `id`, or `None` for the root (and for an id that is
    /// gone). # C: O(log n)
    pub fn parent_of(&self, id: u64) -> Option<u64> { self.nodes.get(&id)?.parent }

    /// DAC owner `(uid, gid)` of node `id`'s DIRECTORY inode (root:root if the
    /// node is gone). # C: O(log n)
    pub fn dir_owner(&self, id: u64) -> (u32, u32) {
        self.nodes.get(&id).map(|n| (n.uid, n.gid)).unwrap_or((0, 0))
    }

    /// DAC owner `(uid, gid)` of control file `(id, file)`: the per-file chown
    /// override if present, else the node's frozen creation owner. # C: O(log n)
    pub fn file_owner(&self, id: u64, file: &str) -> (u32, u32) {
        match self.nodes.get(&id) {
            Some(n) => n.file_owner.get(file).copied().unwrap_or((n.file_uid, n.file_gid)),
            None => (0, 0),
        }
    }

    /// `chown(2)` the cgroup DIRECTORY inode — persists so the re-synthesized
    /// inode keeps the owner (systemd delegation). ENOENT if the node is gone.
    /// # C: O(log n)
    pub fn set_dir_owner(&mut self, id: u64, uid: u32, gid: u32) -> KResult<()> {
        let n = self.nodes.get_mut(&id).ok_or(VfsError::Enoent)?;
        n.uid = uid;
        n.gid = gid;
        Ok(())
    }

    /// `chown(2)` a single control-file inode `(id, file)` — records a per-file
    /// override. If the caller has recursively chowned every currently visible
    /// interface to one owner (systemd's `DelegateSubgroup=` path), carry that
    /// owner forward as the default for controller interfaces which appear only
    /// after a parent enables a controller. A partial delegation leaves the
    /// creation default intact. ENOENT if the node is gone. # C: O(controllers)
    pub fn set_file_owner(&mut self, id: u64, file: &str, uid: u32, gid: u32) -> KResult<()> {
        let files = self.node_files(id);
        let n = self.nodes.get_mut(&id).ok_or(VfsError::Enoent)?;
        n.file_owner.insert(file.to_string(), (uid, gid));
        if !files.is_empty() && files.iter().all(|f| n.file_owner.get(*f) == Some(&(uid, gid))) {
            n.file_uid = uid;
            n.file_gid = gid;
        }
        Ok(())
    }

    /// Stamp the creating task's owner on a freshly created node (Linux
    /// `cgroup_create` uses `current_fsuid`/`current_fsgid`): sets the directory
    /// owner AND the frozen control-file default so a delegated user's own
    /// sub-cgroups are user-owned. # C: O(log n)
    pub fn set_created_owner(&mut self, id: u64, uid: u32, gid: u32) {
        if let Some(n) = self.nodes.get_mut(&id) {
            n.uid = uid;
            n.gid = gid;
            n.file_uid = uid;
            n.file_gid = gid;
        }
    }

    /// Ordered child-cgroup names of `id`.
    /// # C: O(children)
    pub fn child_names(&self, id: u64) -> Vec<String> {
        match self.nodes.get(&id) {
            Some(n) => n.children.keys().cloned().collect(),
            None => Vec::new(),
        }
    }
}
