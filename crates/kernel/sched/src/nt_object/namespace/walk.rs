//! Name comparison and the walk that places a path in the flat namespace.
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

/// Where a path lands: an existing entry, a free name in an existing
/// directory (its canonical spelling), or a failure of the walk.
pub(super) enum Place { Found(usize), Free(String), Missing(NamedObjectState) }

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

/// Index of the entry named `path`. # C: O(N_namespace)
pub(super) fn find(objects: &[NamedObject], path: &str, insensitive: bool) -> Option<usize> {
    objects.iter().position(|entry| same_name(&entry.path, path, insensitive))
}

/// Place `path` (absolute, already link-resolved): found, free below an
/// existing directory, or missing — an absent directory element before the
/// last is `ParentMissing`, a non-directory element `ParentNotDirectory`.
/// # C: O(depth × N_namespace)
pub(super) fn place(objects: &[NamedObject], path: &str, insensitive: bool) -> Place {
    if let Some(index) = find(objects, path, insensitive) { return Place::Found(index); }
    let Some(end) = path.rfind('\\') else { return Place::Missing(NamedObjectState::ParentMissing); };
    let (parent_path, leaf) = (if end == 0 { "\\" } else { &path[..end] }, &path[end + 1..]);
    if leaf.is_empty() { return Place::Missing(NamedObjectState::ParentMissing); }
    let mut prefix = parent_path;
    let mut depth = 0;
    loop {
        if let Some(index) = find(objects, prefix, insensitive) {
            let entry = &objects[index];
            if entry.object.kind() != NtObjectType::Directory { return Place::Missing(NamedObjectState::ParentNotDirectory); }
            if depth != 0 { return Place::Missing(NamedObjectState::ParentMissing); }
            let mut canonical = String::new();
            if entry.path != "\\" { canonical.push_str(&entry.path); }
            canonical.push('\\');
            canonical.push_str(leaf);
            return Place::Free(canonical);
        }
        let Some(end) = prefix.rfind('\\') else { return Place::Missing(NamedObjectState::ParentMissing); };
        prefix = if end == 0 { "\\" } else { &prefix[..end] };
        depth += 1;
    }
}

/// Open-side reading of a placement: a free name or an element below a
/// non-directory is an absent name; an absent directory element before the
/// last is an absent path. # C: O(1)
pub(super) fn open_error(state: NamedObjectState) -> NameLookupError {
    match state { NamedObjectState::ParentMissing => NameLookupError::PathNotFound, _ => NameLookupError::NameNotFound }
}
