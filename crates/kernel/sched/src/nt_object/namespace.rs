//! Canonical named NT object-directory namespace.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};
use super::{NtObject, NtObjectType};

mod desktop;
pub use desktop::{create_desktop, create_window_station, publish_desktop, publish_window_station, unlink_desktop, DesktopPublishError};

#[path = "namespace/lifetime.rs"]
mod lifetime;
pub(super) use lifetime::{retain_handle, release_handle};
pub use lifetime::release_temporary;

#[path = "namespace/named_pipe.rs"]
mod named_pipe;
pub use named_pipe::{create_pipe_instance, pipe_name, release_pipe_instance};

struct NamedObject {
    path: String,
    object: Arc<NtObject>,
    permanent: bool,
}

struct Namespace {
    objects: Vec<NamedObject>,
    next_id: AtomicU64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NamedObjectState { Created, Existing, TypeMismatch, ParentMissing }

/// Maximum number of native object symbolic-link substitutions in one walk.
pub const MAX_SYMBOLIC_LINK_DEPTH: usize = 32;

/// Failure classes for native object-directory symbolic-link traversal.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SymbolicLinkResolutionError { InvalidPath, Loop, Depth }

static OBJECT_NAMESPACE: Spinlock<Namespace, TaskListClass> = Spinlock::new(Namespace {
    objects: Vec::new(), next_id: AtomicU64::new(1),
});

fn fold(byte: u8) -> u8 { if byte.is_ascii_lowercase() { byte - b'a' + b'A' } else { byte } }

fn equal(left: &str, right: &str) -> bool {
    left.len() == right.len() && left.bytes().zip(right.bytes()).all(|(a, b)| fold(a) == fold(b))
}

fn parent(path: &str) -> Option<&str> {
    let end = path.rfind('\\')?;
    if end == 0 { Some("\\") } else { Some(&path[..end]) }
}

fn leaf(path: &str) -> &str { path.rsplit('\\').next().unwrap_or(path) }

fn path_components(path: &str) -> Result<Vec<&str>, SymbolicLinkResolutionError> {
    if path.is_empty() || !path.starts_with('\\') || path.contains('/') || path.contains('\0') {
        return Err(SymbolicLinkResolutionError::InvalidPath);
    }
    if path == "\\" { return Ok(Vec::new()); }
    let mut components = Vec::new();
    for component in path.split('\\').skip(1) {
        if component.is_empty() || component == "." || component == ".." {
            return Err(SymbolicLinkResolutionError::InvalidPath);
        }
        components.push(component);
    }
    Ok(components)
}

fn relative_components(path: &str) -> Result<Vec<&str>, SymbolicLinkResolutionError> {
    if path.is_empty() || path.contains('/') || path.contains('\0') {
        return Err(SymbolicLinkResolutionError::InvalidPath);
    }
    let mut components = Vec::new();
    for component in path.split('\\') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(SymbolicLinkResolutionError::InvalidPath);
        }
        components.push(component);
    }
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

/// Follow native object-directory links while retaining one namespace owner.
/// # C: O(depth × N_namespace)
pub fn resolve_symbolic_links(path: &str) -> Result<String, SymbolicLinkResolutionError> {
    let initial = path_components(path)?;
    let mut components: Vec<String> = initial.into_iter().map(String::from).collect();
    let mut seen = Vec::new();
    let mut depth = 0;
    loop {
        let mut namespace = OBJECT_NAMESPACE.lock();
        seed(&mut namespace);
        let mut replacement = None;
        let mut prefix = String::from("\\");
        for index in 0..components.len() {
            if prefix.len() != 1 { prefix.push('\\'); }
            prefix.push_str(&components[index]);
            let Some(entry) = namespace.objects.iter().find(|entry| equal(&entry.path, &prefix)) else { continue; };
            if entry.object.kind() != NtObjectType::SymbolicLink { continue; }
            if seen.iter().any(|id| *id == entry.object.id()) {
                return Err(SymbolicLinkResolutionError::Loop);
            }
            if depth >= MAX_SYMBOLIC_LINK_DEPTH {
                return Err(SymbolicLinkResolutionError::Depth);
            }
            let Some(link) = entry.object.symbolic_link() else {
                return Err(SymbolicLinkResolutionError::InvalidPath);
            };
            let target = link.target();
            let target_components = if target.is_empty() { Vec::new() }
                else if target.starts_with('\\') { path_components(target)? }
                else { relative_components(target)? };
            let target_components = target_components.into_iter().map(String::from).collect::<Vec<_>>();
            let mut next = if target.starts_with('\\') { Vec::new() } else {
                components[..index].to_vec()
            };
            next.extend(target_components);
            next.extend_from_slice(&components[index + 1..]);
            seen.push(entry.object.id());
            components = next;
            depth += 1;
            replacement = Some(());
            break;
        }
        drop(namespace);
        if replacement.is_none() { return Ok(make_path(&components)); }
    }
}

fn seed(namespace: &mut Namespace) {
    if !namespace.objects.is_empty() { return; }
    for path in ["\\", "\\KnownDlls", "\\BaseNamedObjects", "\\KernelObjects", "\\Device", "\\Device\\NamedPipe", "\\??", "\\Sessions", "\\Windows", "\\Windows\\WindowStations"] {
        let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
        namespace.objects.push(NamedObject { path: path.into(), object: NtObject::new(NtObjectType::Directory, id), permanent: true });
    }
    // `\DosDevices` is the root's link to the DOS device directory, so both
    // spellings reach one directory and one set of drive links.
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    namespace.objects.push(NamedObject { path: DOS_DEVICES_LINK.into(),
        object: NtObject::new_symbolic_link(id, DOS_DEVICES.into()), permanent: true });
    // `\??\PIPE` reaches the named-pipe device that owns every pipe name.
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    namespace.objects.push(NamedObject { path: super::pipe::uapi::NAMED_PIPE_LINK.into(),
        object: NtObject::new_symbolic_link(id, super::pipe::uapi::NAMED_PIPE_DEVICE.into()), permanent: true });
    // The mount point manager device and its DOS name.
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    namespace.objects.push(NamedObject { path: MOUNT_MANAGER_DEVICE.into(),
        object: NtObject::new(NtObjectType::Device, id), permanent: true });
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    namespace.objects.push(NamedObject { path: MOUNT_MANAGER_LINK.into(),
        object: NtObject::new_symbolic_link(id, MOUNT_MANAGER_DEVICE.into()), permanent: true });
    // The console device and the DOS names of the caller's console.
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    namespace.objects.push(NamedObject { path: super::condrv::CONDRV_DEVICE.into(),
        object: NtObject::new(NtObjectType::Device, id), permanent: true });
    for (link, target) in CONSOLE_LINKS {
        let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
        namespace.objects.push(NamedObject { path: link.into(), object: NtObject::new_symbolic_link(id, target.into()), permanent: true });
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

/// Follow links in every component but the last: an open that names a link
/// itself still reaches it through linked parent directories.
/// # C: O(depth × N_namespace)
pub fn resolve_parent_symbolic_links(path: &str) -> Result<String, SymbolicLinkResolutionError> {
    path_components(path)?;
    let Some(parent_path) = parent(path) else { return Err(SymbolicLinkResolutionError::InvalidPath); };
    if path == "\\" { return Ok(path.into()); }
    let mut resolved = resolve_symbolic_links(parent_path)?;
    if resolved.len() != 1 { resolved.push('\\'); }
    resolved.push_str(leaf(path));
    Ok(resolved)
}

/// Resolve a case-insensitive absolute object-directory path. # C: O(N_namespace)
pub fn lookup_directory(path: &str) -> Option<Arc<NtObject>> {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    namespace.objects.iter().find(|entry| equal(&entry.path, path)
        && entry.object.kind() == NtObjectType::Directory).map(|entry| Arc::clone(&entry.object))
}

/// Resolve a named object of the requested type without creating state. # C: O(N_namespace)
pub fn lookup_object(path: &str, kind: NtObjectType) -> Option<Arc<NtObject>> {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    namespace.objects.iter().find(|entry| equal(&entry.path, path)
        && entry.object.kind() == kind).map(|entry| Arc::clone(&entry.object))
}

/// Resolve a named object of any type without creating state. # C: O(N_namespace)
pub fn lookup_named(path: &str) -> Option<Arc<NtObject>> {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    namespace.objects.iter().find(|entry| equal(&entry.path, path)).map(|entry| Arc::clone(&entry.object))
}

/// Create or reopen one named event while retaining one canonical object. # C: O(N_namespace)
/// A fresh object identity from the namespace's counter, for an unnamed
/// kernel-owned object. # C: O(1)
pub(super) fn next_object_id() -> u64 { OBJECT_NAMESPACE.lock().next_id.fetch_add(1, Ordering::Relaxed) }

pub fn create_event(path: &str, manual_reset: bool, initial_state: bool) -> (Arc<NtObject>, NamedObjectState) {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    if let Some(entry) = namespace.objects.iter().find(|entry| equal(&entry.path, path)) {
        return (Arc::clone(&entry.object), if entry.object.kind() == NtObjectType::Event {
            NamedObjectState::Existing
        } else { NamedObjectState::TypeMismatch });
    }
    let Some(parent_path) = parent(path) else {
        return (NtObject::new_event(0, manual_reset, initial_state), NamedObjectState::ParentMissing);
    };
    if !namespace.objects.iter().any(|entry| equal(&entry.path, parent_path)
        && entry.object.kind() == NtObjectType::Directory) {
        return (NtObject::new_event(0, manual_reset, initial_state), NamedObjectState::ParentMissing);
    }
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    let object = NtObject::new_event(id, manual_reset, initial_state);
    namespace.objects.push(NamedObject { path: path.into(), object: Arc::clone(&object), permanent: false });
    (object, NamedObjectState::Created)
}

/// Create or reopen one named semaphore while retaining one canonical object. # C: O(N_namespace)
pub fn create_semaphore(path: &str, initial: i64, maximum: i64) -> (Arc<NtObject>, NamedObjectState) {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    if let Some(entry) = namespace.objects.iter().find(|entry| equal(&entry.path, path)) {
        return (Arc::clone(&entry.object), if entry.object.kind() == NtObjectType::Semaphore {
            NamedObjectState::Existing
        } else { NamedObjectState::TypeMismatch });
    }
    let Some(parent_path) = parent(path) else {
        return (NtObject::new_semaphore(0, initial, maximum), NamedObjectState::ParentMissing);
    };
    if !namespace.objects.iter().any(|entry| equal(&entry.path, parent_path)
        && entry.object.kind() == NtObjectType::Directory) {
        return (NtObject::new_semaphore(0, initial, maximum), NamedObjectState::ParentMissing);
    }
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    let object = NtObject::new_semaphore(id, initial, maximum);
    namespace.objects.push(NamedObject { path: path.into(), object: Arc::clone(&object), permanent: false });
    (object, NamedObjectState::Created)
}

/// Publish one keyed event in the canonical namespace or return the existing
/// identity under that name. # C: O(N_namespace)
pub fn create_keyed_event(path: &str) -> (Arc<NtObject>, NamedObjectState) {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    if let Some(entry) = namespace.objects.iter().find(|entry| equal(&entry.path, path)) {
        return (Arc::clone(&entry.object), if entry.object.kind() == NtObjectType::KeyedEvent {
            NamedObjectState::Existing
        } else { NamedObjectState::TypeMismatch });
    }
    let Some(parent_path) = parent(path) else {
        return (NtObject::new_keyed_event(0), NamedObjectState::ParentMissing);
    };
    if !namespace.objects.iter().any(|entry| equal(&entry.path, parent_path)
        && entry.object.kind() == NtObjectType::Directory) {
        return (NtObject::new_keyed_event(0), NamedObjectState::ParentMissing);
    }
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    let object = NtObject::new_keyed_event(id);
    namespace.objects.push(NamedObject { path: path.into(), object: Arc::clone(&object), permanent: false });
    (object, NamedObjectState::Created)
}

/// Publish `object` under `path`, or return the identity already named there:
/// `Existing` when it has the same type, `TypeMismatch` otherwise.
/// # C: O(N_namespace)
pub fn publish(path: &str, object: Arc<NtObject>) -> (Arc<NtObject>, NamedObjectState) {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    if let Some(entry) = namespace.objects.iter().find(|entry| equal(&entry.path, path)) {
        return (Arc::clone(&entry.object), if entry.object.kind() == object.kind() {
            NamedObjectState::Existing
        } else { NamedObjectState::TypeMismatch });
    }
    let Some(parent_path) = parent(path) else { return (object, NamedObjectState::ParentMissing); };
    if !namespace.objects.iter().any(|entry| equal(&entry.path, parent_path)
        && entry.object.kind() == NtObjectType::Directory) {
        return (object, NamedObjectState::ParentMissing);
    }
    namespace.objects.push(NamedObject { path: path.into(), object: Arc::clone(&object), permanent: false });
    (object, NamedObjectState::Created)
}

/// Remove the permanence reference from a named object. # C: O(N_namespace)
pub fn make_temporary(object: &NtObject) {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    let Some(index) = namespace.objects.iter().position(|entry|
        core::ptr::eq(entry.object.as_ref(), object)) else { return; };
    namespace.objects[index].permanent = false;
}

/// Retain a named object's namespace reference after its handles close. # C: O(N_namespace)
pub fn make_permanent(object: &NtObject) {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    let Some(index) = namespace.objects.iter().position(|entry|
        core::ptr::eq(entry.object.as_ref(), object)) else { return; };
    namespace.objects[index].permanent = true;
}

/// Remove `object`'s name now, whatever its permanence or handle count.
/// # C: O(N_namespace)
pub fn unlink(object: &NtObject) {
    let removed = {
        let mut namespace = OBJECT_NAMESPACE.lock();
        let index = namespace.objects.iter().position(|entry| core::ptr::eq(entry.object.as_ref(), object));
        index.map(|index| namespace.objects.remove(index))
    };
    drop(removed);
}

/// Return the canonical path of a directory object. # C: O(N_namespace)
pub fn directory_path(object: &NtObject) -> Option<String> {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    namespace.objects.iter().find(|entry| core::ptr::eq(entry.object.as_ref(), object)
        && entry.object.kind() == NtObjectType::Directory).map(|entry| entry.path.clone())
}

/// Return the canonical name for one published object, if it has one. # C: O(N_namespace)
pub fn object_name(object: &NtObject) -> Option<String> {
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    namespace.objects.iter().find(|entry| core::ptr::eq(entry.object.as_ref(), object))
        .map(|entry| entry.path.clone())
}

/// Snapshot immediate object-directory children for a directory handle. # C: O(N_namespace)
pub fn directory_entries(object: &NtObject) -> Vec<(String, String)> {
    let Some(path) = directory_path(object) else { return Vec::new(); };
    let namespace = OBJECT_NAMESPACE.lock();
    namespace.objects.iter().filter_map(|entry| {
        if parent(&entry.path).map(|value| equal(value, &path)) != Some(true) { return None; }
        let kind = match entry.object.kind() {
            NtObjectType::Directory => "Directory",
            NtObjectType::Event => "Event",
            NtObjectType::Semaphore => "Semaphore",
            NtObjectType::Section => "Section",
            NtObjectType::Mutant => "Mutant",
            NtObjectType::Timer => "Timer",
            NtObjectType::SymbolicLink => "SymbolicLink",
            NtObjectType::NamedPipe => "NamedPipe",
            NtObjectType::ActivationContext => "ActivationContext",
            NtObjectType::WindowStation => "WindowStation",
            NtObjectType::Desktop => "Desktop",
            NtObjectType::Device => "Device",
            _ => "Object",
        };
        Some((leaf(&entry.path).into(), kind.into()))
    }).collect()
}

#[cfg(test)]
#[path = "namespace/tests/objects.rs"]
mod tests;
