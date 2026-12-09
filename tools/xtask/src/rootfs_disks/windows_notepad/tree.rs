//! A staged root tree: owned directories, files and links with mode and
//! group (owner always root). One tree, three writers: a debugfs request
//! for a dev root image (`script`), a host directory a package build copies
//! (`export`) and that package's file list (`rpm_files`).
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Kind { Dir, File(PathBuf), Link(String) }

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Node { pub path: String, pub kind: Kind, pub mode: u32, pub gid: u32 }

#[derive(Debug, Default)]
pub(super) struct Tree { pub nodes: Vec<Node> }

/// Group names the file list carries for the groups a node may have.
const GROUPS: [(u32, &str); 2] = [(0, "root"), (10, "wheel")];
const DIR_TYPE: u32 = 0o040000;
const FILE_TYPE: u32 = 0o100000;
/// Configuration an administrator may edit and machine state the services
/// rewrite (`31x§2`); an upgrade keeps the local copy.
const CONFIG_ROOTS: [&str; 2] = ["/etc/", "/var/lib/oxide/windows/"];

impl Tree {
    /// # C: O(1)
    pub(super) fn dir(&mut self, path: &str, mode: u32, gid: u32) { self.nodes.push(Node { path: path.into(), kind: Kind::Dir, mode, gid }); }
    /// # C: O(1)
    pub(super) fn file(&mut self, path: &str, source: PathBuf, mode: u32) { self.nodes.push(Node { path: path.into(), kind: Kind::File(source), mode, gid: 0 }); }
    /// # C: O(1)
    pub(super) fn link(&mut self, path: &str, target: &str) { self.nodes.push(Node { path: path.into(), kind: Kind::Link(target.into()), mode: 0o777, gid: 0 }); }
    /// Replace the node at `node.path`, in place, or append it. # C: O(nodes)
    pub(super) fn put(&mut self, node: Node) {
        match self.nodes.iter_mut().find(|have| have.path == node.path) { Some(have) => *have = node, None => self.nodes.push(node) }
    }
    /// # C: O(nodes)
    pub(super) fn get(&self, path: &str) -> Option<&Node> { self.nodes.iter().find(|node| node.path == path) }

    /// debugfs request: each unowned parent created (an existing one is
    /// kept), then each node replaced. A link where a directory belongs is
    /// removed first, never a path through it: debugfs follows an
    /// intermediate link, which would rewrite the link's target.
    /// # C: O(nodes · depth)
    pub(super) fn script(&self) -> String {
        let mut out = String::new();
        let mut made: Vec<&str> = Vec::new();
        for node in &self.nodes {
            for (at, _) in node.path.match_indices('/').skip(1) {
                let parent = &node.path[..at];
                if made.contains(&parent) || self.get(parent).is_some() { continue; }
                out.push_str(&format!("mkdir \"{parent}\"\n"));
                made.push(parent);
            }
            let path = &node.path;
            match &node.kind {
                Kind::Dir => out.push_str(&format!("rm \"{path}\"\nmkdir \"{path}\"\nsif \"{path}\" mode 0{:o}\n", DIR_TYPE | node.mode)),
                Kind::File(source) => out.push_str(&format!("rm \"{path}\"\nwrite \"{}\" \"{path}\"\nsif \"{path}\" mode 0{:o}\n", source.display(), FILE_TYPE | node.mode)),
                Kind::Link(target) => { out.push_str(&format!("rm \"{path}\"\nsymlink \"{path}\" \"{target}\"\n")); continue; }
            }
            out.push_str(&format!("sif \"{path}\" uid 0\nsif \"{path}\" gid {}\n", node.gid));
        }
        out
    }

    /// Write the tree under host directory `root`. # C: O(file bytes)
    pub(super) fn export(&self, root: &Path) -> Result<(), String> {
        for node in &self.nodes {
            let at = root.join(node.path.trim_start_matches('/'));
            if let Some(parent) = at.parent() { fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?; }
            match &node.kind {
                Kind::Dir => fs::create_dir_all(&at).map_err(|e| format!("mkdir {}: {e}", at.display()))?,
                Kind::File(source) => { fs::copy(source, &at).map_err(|e| format!("copy {} -> {}: {e}", source.display(), at.display()))?; }
                Kind::Link(target) => { let _ = fs::remove_file(&at); std::os::unix::fs::symlink(target, &at).map_err(|e| format!("symlink {}: {e}", at.display()))?; continue; }
            }
            fs::set_permissions(&at, fs::Permissions::from_mode(node.mode)).map_err(|e| format!("chmod {}: {e}", at.display()))?;
        }
        Ok(())
    }

    /// The package's `%files` list: every node with its mode and group; an
    /// owned directory as `%dir`, a file under `/etc` as kept configuration.
    /// # C: O(nodes)
    pub(super) fn rpm_files(&self) -> Result<String, String> {
        let mut out = String::new();
        for node in &self.nodes {
            let group = GROUPS.iter().find(|(gid, _)| *gid == node.gid).map(|(_, name)| *name).ok_or_else(|| format!("{}: no group name for gid {}", node.path, node.gid))?;
            if node.path.contains(['"', '*', '?', '[', '%']) { return Err(format!("{}: not a literal file-list path", node.path)); }
            let attr = format!("%attr({:o},root,{group})", node.mode);
            match node.kind {
                Kind::Dir => out.push_str(&format!("%dir {attr} \"{}\"\n", node.path)),
                Kind::File(_) if CONFIG_ROOTS.iter().any(|root| node.path.starts_with(root)) => out.push_str(&format!("%config(noreplace) {attr} \"{}\"\n", node.path)),
                Kind::File(_) => out.push_str(&format!("{attr} \"{}\"\n", node.path)),
                Kind::Link(_) => out.push_str(&format!("\"{}\"\n", node.path)),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
#[path = "tests/tree.rs"]
mod tests;
