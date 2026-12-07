//! Name comparison and the walk that places a path in the directory tree.
//!
//! A path is a sequence of `\`-separated elements; `/`, `.` and `..` are
//! ordinary name characters. Elements compare exactly unless the caller asks
//! `OBJ_CASE_INSENSITIVE`, which folds each character to lower case.
use super::*;

/// `OBJ_CASE_INSENSITIVE`: names compare ignoring case.
pub const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;

/// Why a path names no object.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NameLookupError {
    /// The last element is absent, or an element below a non-directory.
    NameNotFound,
    /// A directory element before the last is absent.
    PathNotFound,
}

fn fold_char(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) { (Some(only), None) => only, _ => c }
}
/// Whether two names are the same name under the case rule. # C: O(len)
pub(super) fn same_name(left: &str, right: &str, insensitive: bool) -> bool {
    if !insensitive { return left == right; }
    let (mut a, mut b) = (left.chars(), right.chars());
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if fold_char(x) == fold_char(y) => {}
            _ => return false,
        }
    }
}

/// Where a path lands: an existing object, a free name in an existing
/// directory (the directory and the caller's leaf), or a failure of the walk.
pub(super) enum Place { Found(Arc<NtObject>), Free(Arc<NtObject>, String), Missing(NamedObjectState) }

/// Place `name` (already link-resolved) by walking the directory tree from
/// the root, or from the directory a `Below` name starts at: an absent
/// directory element before the last is `ParentMissing`, a non-directory
/// element `ParentNotDirectory`. Every reference taken on the way is left in
/// `trail` so the caller drops it after releasing the namespace lock. Below
/// the named-pipe device the rest of the path is one pipe name; below the
/// socket device it is consumed and the device is the object found.
/// # C: O(depth × children)
pub(super) fn place(ns: &mut Namespace, name: &NsName, insensitive: bool, trail: &mut Vec<Arc<NtObject>>) -> Place {
    let (mut current, mut rest) = match name {
        NsName::Absolute(path) => {
            let Some(root) = ns.root.clone() else { return Place::Missing(NamedObjectState::ParentMissing); };
            trail.push(Arc::clone(&root));
            if !path.starts_with('\\') { return Place::Missing(NamedObjectState::ParentMissing); }
            if path == "\\" { return Place::Found(root); }
            (root, &path[1..])
        }
        NsName::Below(dir, relative) => {
            if relative.is_empty() { return Place::Found(Arc::clone(dir)); }
            (Arc::clone(dir), relative.as_str())
        }
    };
    loop {
        // Below the named-pipe and mailslot devices the rest is one name.
        let pipe_device = [&ns.pipe_dir, &ns.mailslot_dir].iter().any(|dir| dir.as_ref().is_some_and(|dir| Arc::ptr_eq(dir, &current)));
        let (leaf, tail) = match rest.find('\\') { Some(at) if !pipe_device => (&rest[..at], Some(&rest[at + 1..])), _ => (rest, None) };
        if leaf.is_empty() { return Place::Missing(NamedObjectState::ParentMissing); }
        let found = tree::child(ns, &current, leaf, insensitive);
        let Some(tail) = tail else {
            return match found {
                Some(object) => Place::Found(object),
                None if current.kind() == NtObjectType::Directory => Place::Free(current, leaf.into()),
                None => Place::Missing(NamedObjectState::ParentNotDirectory),
            };
        };
        let Some(next) = found else { return Place::Missing(NamedObjectState::ParentMissing); };
        trail.push(Arc::clone(&next));
        if consumes_rest(ns, &next) { return Place::Found(next); }
        if !tree::is_container(next.kind()) { return Place::Missing(NamedObjectState::ParentNotDirectory); }
        current = next; rest = tail;
    }
}

/// Whether `object` is a device that consumes the whole name left below it
/// (the socket device): every such name opens the device. # C: O(1)
pub(super) fn consumes_rest(ns: &Namespace, object: &Arc<NtObject>) -> bool {
    ns.socket_device.as_ref().is_some_and(|device| Arc::ptr_eq(device, object))
}

/// Object named exactly `name`, links not followed. # C: O(depth × children)
pub(super) fn find(ns: &mut Namespace, name: &NsName, insensitive: bool, trail: &mut Vec<Arc<NtObject>>) -> Option<Arc<NtObject>> {
    match place(ns, name, insensitive, trail) { Place::Found(object) => Some(object), _ => None }
}

/// Open-side reading of a placement: a free name or an element below a
/// non-directory is an absent name; an absent directory element before the
/// last is an absent path. # C: O(1)
pub(super) fn open_error(state: NamedObjectState) -> NameLookupError {
    match state { NamedObjectState::ParentMissing => NameLookupError::PathNotFound, _ => NameLookupError::NameNotFound }
}
