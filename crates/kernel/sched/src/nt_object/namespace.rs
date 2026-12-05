//! Canonical named NT object-directory namespace.
//!
//! Module manifest: `tree` directory objects and the parent-pinning name;
//! `walk` name comparison and path placement; `seed` the boot namespace;
//! `lifetime` handle counts; `named_pipe` pipe names below the pipe device;
//! `desktop` station and desktop publication.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};
use super::{NtObject, NtObjectType};

mod desktop;
pub use desktop::{create_desktop, create_window_station, publish_desktop, publish_window_station, unlink_desktop, DesktopPublishError};

#[path = "namespace/lifetime.rs"]
mod lifetime;
pub(super) use lifetime::{retain_handle, release_handle};

#[path = "namespace/named_pipe.rs"]
mod named_pipe;
pub use named_pipe::{create_unnamed_pipe, create_pipe_instance, pipe_name, published_pipe_name, release_pipe_instance};

#[path = "namespace/walk.rs"]
mod walk;
pub use walk::{NameLookupError, OBJ_CASE_INSENSITIVE};
use walk::{find, place, same_name, Place};

#[path = "namespace/tree.rs"]
mod tree;
pub(super) use tree::NsCell;

#[path = "namespace/seed.rs"]
mod seed;
pub use seed::{session_base_named_objects, AFD_DEVICE, MAILSLOT_DEVICE, NULL_DEVICE, OBJECT_TYPES, BASE_NAMED_OBJECTS, DEFAULT_SESSION, SESSIONS, SESSION_BNO_LINKS, SYSTEM_SESSION};
use seed::seed;

struct Namespace {
    /// Root directory; `None` until the first use seeds the namespace.
    root: Option<Arc<NtObject>>,
    /// Named-pipe device directory: below it the rest of a path is one name.
    pipe_dir: Option<Arc<NtObject>>,
    next_id: AtomicU64,
}

/// Outcome of placing a new object under a name.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NamedObjectState {
    Created,
    /// The name holds an object of the same type.
    Existing,
    /// The name holds an object of another type.
    TypeMismatch,
    /// A directory element before the last is absent.
    ParentMissing,
    /// An element before the last names an object that is not a directory.
    ParentNotDirectory,
}

/// Maximum number of native object symbolic-link substitutions in one walk.
pub const MAX_SYMBOLIC_LINK_DEPTH: usize = 32;

/// Failure classes for native object-directory symbolic-link traversal.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SymbolicLinkResolutionError {
    /// Not absolute, or an empty element.
    InvalidPath,
    /// More than `MAX_SYMBOLIC_LINK_DEPTH` substitutions, a cycle included.
    Depth,
}

static OBJECT_NAMESPACE: Spinlock<Namespace, TaskListClass> = Spinlock::new(Namespace {
    root: None, pipe_dir: None, next_id: AtomicU64::new(1),
});

fn equal(left: &str, right: &str) -> bool { same_name(left, right, true) }

/// References taken under the namespace lock, dropped after it is released
/// so no object's final release runs while the lock is held.
type Trail = Vec<Arc<NtObject>>;

fn parent(path: &str) -> Option<&str> {
    let end = path.rfind('\\')?;
    if end == 0 { Some("\\") } else { Some(&path[..end]) }
}

fn leaf(path: &str) -> &str { path.rsplit('\\').next().unwrap_or(path) }

fn path_components(path: &str) -> Result<Vec<&str>, SymbolicLinkResolutionError> {
    if !path.starts_with('\\') { return Err(SymbolicLinkResolutionError::InvalidPath); }
    if path == "\\" { return Ok(Vec::new()); }
    relative_components(&path[1..])
}

fn relative_components(path: &str) -> Result<Vec<&str>, SymbolicLinkResolutionError> {
    let components: Vec<&str> = path.split('\\').collect();
    if components.iter().any(|component| component.is_empty()) { return Err(SymbolicLinkResolutionError::InvalidPath); }
    Ok(components)
}

fn make_path(components: &[String]) -> String {
    let mut path = String::from("\\");
    for component in components {
        if path.len() != 1 { path.push('\\'); }
        path.push_str(component);
    }
    path
}

/// Follow native object-directory links, comparing names case-insensitively.
/// # C: O(depth × N_namespace)
pub fn resolve_symbolic_links(path: &str) -> Result<String, SymbolicLinkResolutionError> {
    resolve_symbolic_links_as(path, true)
}

/// Follow native object-directory links in every element under the caller's
/// case rule. A cycle ends at the substitution bound. # C: O(depth × N_namespace)
pub fn resolve_symbolic_links_as(path: &str, insensitive: bool) -> Result<String, SymbolicLinkResolutionError> {
    let initial = path_components(path)?;
    let mut components: Vec<String> = initial.into_iter().map(String::from).collect();
    let mut depth = 0;
    loop {
        let mut trail = Trail::new();
        let mut namespace = OBJECT_NAMESPACE.lock();
        seed(&mut namespace);
        let mut replacement = None;
        let mut prefix = String::from("\\");
        for index in 0..components.len() {
            if prefix.len() != 1 { prefix.push('\\'); }
            prefix.push_str(&components[index]);
            let Some(object) = find(&mut namespace, &prefix, insensitive, &mut trail) else { continue; };
            trail.push(Arc::clone(&object));
            if object.kind() != NtObjectType::SymbolicLink { continue; }
            if depth >= MAX_SYMBOLIC_LINK_DEPTH { drop(namespace); return Err(SymbolicLinkResolutionError::Depth); }
            let Some(link) = object.symbolic_link() else { drop(namespace); return Err(SymbolicLinkResolutionError::InvalidPath); };
            let target = link.target();
            let target_components = if target.is_empty() { Vec::new() }
                else if target.starts_with('\\') { path_components(target)? }
                else { relative_components(target)? };
            let target_components = target_components.into_iter().map(String::from).collect::<Vec<_>>();
            let mut next = if target.starts_with('\\') { Vec::new() } else { components[..index].to_vec() };
            next.extend(target_components);
            next.extend_from_slice(&components[index + 1..]);
            components = next;
            depth += 1;
            replacement = Some(());
            break;
        }
        drop(namespace);
        drop(trail);
        if replacement.is_none() { return Ok(make_path(&components)); }
    }
}

/// DOS console names and the console-device names they reach.
pub const CONSOLE_LINKS: [(&str, &str); 3] = [("\\??\\CONIN$", "\\Device\\ConDrv\\CurrentIn"),
    ("\\??\\CONOUT$", "\\Device\\ConDrv\\CurrentOut"), ("\\??\\CON", "\\Device\\ConDrv\\Console")];

/// Mount point manager device.
pub const MOUNT_MANAGER_DEVICE: &str = "\\Device\\MountPointManager";
/// DOS-device link naming the mount point manager.
pub const MOUNT_MANAGER_LINK: &str = "\\??\\MountPointManager";

/// Root link naming the DOS device directory.
pub const DOS_DEVICES_LINK: &str = "\\DosDevices";
/// DOS device directory holding drive and device links.
pub const DOS_DEVICES: &str = "\\??";

/// Follow links in every element but the last, case-insensitively.
/// # C: O(depth × N_namespace)
pub fn resolve_parent_symbolic_links(path: &str) -> Result<String, SymbolicLinkResolutionError> {
    resolve_parent_symbolic_links_as(path, true)
}

/// Follow links in every element but the last (`OBJ_OPENLINK`): an open that
/// names a link itself still reaches it through linked parent directories.
/// # C: O(depth × N_namespace)
pub fn resolve_parent_symbolic_links_as(path: &str, insensitive: bool) -> Result<String, SymbolicLinkResolutionError> {
    path_components(path)?;
    if path == "\\" { return Ok(path.into()); }
    let Some(parent_path) = parent(path) else { return Err(SymbolicLinkResolutionError::InvalidPath); };
    let mut resolved = resolve_symbolic_links_as(parent_path, insensitive)?;
    if resolved.len() != 1 { resolved.push('\\'); }
    resolved.push_str(leaf(path));
    Ok(resolved)
}

/// Resolve a case-insensitive absolute object-directory path. # C: O(N_namespace)
pub fn lookup_directory(path: &str) -> Option<Arc<NtObject>> {
    lookup_object(path, NtObjectType::Directory)
}

/// Resolve a named object of the requested type without creating state. # C: O(N_namespace)
pub fn lookup_object(path: &str, kind: NtObjectType) -> Option<Arc<NtObject>> {
    lookup_named(path).filter(|object| object.kind() == kind)
}

/// Resolve a named object of any type without creating state. # C: O(N_namespace)
pub fn lookup_named(path: &str) -> Option<Arc<NtObject>> { lookup_as(path, true).ok() }

/// Resolve a link-resolved absolute path under the caller's case rule,
/// telling an absent last element from an absent directory before it.
/// # C: O(depth × children)
pub fn lookup_as(path: &str, insensitive: bool) -> Result<Arc<NtObject>, NameLookupError> {
    let mut trail = Trail::new();
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    match place(&mut namespace, path, insensitive, &mut trail) {
        Place::Found(object) => Ok(object),
        Place::Free(parent, _) => { trail.push(parent); Err(NameLookupError::NameNotFound) }
        Place::Missing(state) => Err(walk::open_error(state)),
    }
}

/// A fresh object identity from the namespace's counter, for an unnamed
/// kernel-owned object. # C: O(1)
pub(super) fn next_object_id() -> u64 { OBJECT_NAMESPACE.lock().next_id.fetch_add(1, Ordering::Relaxed) }

/// Create or reopen one named event. # C: O(depth × children)
pub fn create_event(path: &str, manual_reset: bool, initial_state: bool) -> (Arc<NtObject>, NamedObjectState) {
    publish(path, NtObject::new_event(next_object_id(), manual_reset, initial_state))
}

/// Create or reopen one named semaphore. # C: O(depth × children)
pub fn create_semaphore(path: &str, initial: i64, maximum: i64) -> (Arc<NtObject>, NamedObjectState) {
    publish(path, NtObject::new_semaphore(next_object_id(), initial, maximum))
}

/// Create or reopen one named keyed event. # C: O(depth × children)
pub fn create_keyed_event(path: &str) -> (Arc<NtObject>, NamedObjectState) {
    publish(path, NtObject::new_keyed_event(next_object_id()))
}

/// Publish `object` under `path`, comparing names case-insensitively.
/// # C: O(depth × children)
pub fn publish(path: &str, object: Arc<NtObject>) -> (Arc<NtObject>, NamedObjectState) {
    publish_as(path, object, true)
}

/// Publish `object` under the link-resolved `path`, or return the identity
/// already named there: `Existing` when it has the same type, `TypeMismatch`
/// otherwise. The name lives while the object does and pins its directory.
/// # C: O(depth × children)
pub fn publish_as(path: &str, object: Arc<NtObject>, insensitive: bool) -> (Arc<NtObject>, NamedObjectState) {
    let mut trail = Trail::new();
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    match place(&mut namespace, path, insensitive, &mut trail) {
        Place::Found(existing) => {
            let state = if existing.kind() == object.kind() { NamedObjectState::Existing } else { NamedObjectState::TypeMismatch };
            trail.push(object);
            (existing, state)
        }
        Place::Free(parent, leaf) => {
            tree::link(&mut namespace, &parent, leaf, &object, false);
            trail.push(parent);
            (object, NamedObjectState::Created)
        }
        Place::Missing(state) => (object, state),
    }
}

/// Remove the permanence reference from a named object; with no other
/// reference left the object, and so its name, goes. # C: O(siblings)
pub fn make_temporary(object: &Arc<NtObject>) {
    let released = { let mut namespace = OBJECT_NAMESPACE.lock(); tree::set_permanent(&mut namespace, object, false) };
    drop(released);
}

/// Retain a named object while no handle or reference holds it. # C: O(siblings)
pub fn make_permanent(object: &Arc<NtObject>) {
    let mut namespace = OBJECT_NAMESPACE.lock();
    let _ = tree::set_permanent(&mut namespace, object, true);
}

/// Remove `object`'s name now, whatever its permanence or references.
/// # C: O(siblings)
pub fn unlink(object: &NtObject) {
    let released = { let mut namespace = OBJECT_NAMESPACE.lock(); tree::unlink(&mut namespace, object) };
    drop(released);
}

/// Return the canonical path of a directory object. # C: O(depth)
pub fn directory_path(object: &NtObject) -> Option<String> {
    if object.kind() != NtObjectType::Directory { return None; }
    object_name(object)
}

/// Return the canonical name of one linked object, if it has one. # C: O(depth)
pub fn object_name(object: &NtObject) -> Option<String> {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    tree::path_of(&mut namespace, object)
}

/// Snapshot immediate children of a directory object: leaf and type name. # C: O(children)
pub fn directory_entries(object: &NtObject) -> Vec<(String, String)> {
    if object.kind() != NtObjectType::Directory { return Vec::new(); }
    let children = { let mut namespace = OBJECT_NAMESPACE.lock(); seed(&mut namespace); tree::children(&mut namespace, object) };
    children.iter().map(|(leaf, child)| (leaf.clone(), String::from(child.kind().type_name()))).collect()
}

#[cfg(test)]
#[path = "namespace/tests/objects.rs"]
mod tests;
