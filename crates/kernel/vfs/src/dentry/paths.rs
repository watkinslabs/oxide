use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::Dentry;

impl Dentry {
    /// Absolute global path for this dentry. # C: O(depth × N_mounts)
    pub fn absolute_path(&self) -> Vec<u8> {
        crate::dcache::read_rename_consistent(|| self.absolute_path_once())
    }

    fn absolute_path_once(&self) -> Vec<u8> {
        if let Some(dyn_name) = self.d_dname() { return dyn_name.into_bytes(); }
        let mut parts: Vec<String> = Vec::new();
        let (parent, name) = self.parent_and_name();
        if !name.is_empty() { parts.push(name); }
        let mut cur: Option<Arc<Dentry>> = match parent {
            Some(p) => Some(p),
            None if self.is_root() => crate::mount::mountpoint_for_root_ptr(self as *const Dentry),
            None => None,
        };
        while let Some(d) = cur {
            let (parent, name) = d.parent_and_name();
            if !name.is_empty() { parts.push(name); }
            cur = match parent {
                Some(p) => Some(p),
                None if d.is_root() => crate::mount::mountpoint_for_root_ptr(Arc::as_ptr(&d)),
                None => None,
            };
        }
        if parts.is_empty() { return alloc::vec![b'/']; }
        let mut out: Vec<u8> = Vec::new();
        for name in parts.iter().rev() {
            out.push(b'/');
            out.extend_from_slice(name.as_bytes());
        }
        out
    }

    /// Filesystem-internal path string for this dentry. # C: O(depth)
    pub fn dentry_path(&self, root: Option<&Arc<Dentry>>) -> String {
        crate::dcache::read_rename_consistent(|| self.dentry_path_once(root))
    }

    fn dentry_path_once(&self, root: Option<&Arc<Dentry>>) -> String {
        if let Some(dyn_name) = self.d_dname() { return dyn_name; }
        let root_ptr = root.map(Arc::as_ptr);
        let me_ptr = self as *const Dentry;
        let mut parts: Vec<String> = Vec::new();
        if root_ptr != Some(me_ptr) && !self.is_root() && !self.is_disconnected() {
            let (mut cur, name) = self.parent_and_name();
            if !name.is_empty() { parts.push(name); }
            while let Some(d) = cur {
                if root_ptr == Some(Arc::as_ptr(&d)) || d.is_root() || d.is_disconnected() { break; }
                let (parent, name) = d.parent_and_name();
                if !name.is_empty() { parts.push(name); }
                cur = parent;
            }
        }
        let mut out = String::new();
        if parts.is_empty() { out.push('/'); }
        else { for name in parts.iter().rev() { out.push('/'); out.push_str(name); } }
        if self.is_unlinked() || self.is_disconnected() { out.push_str(" (deleted)"); }
        out
    }
}
