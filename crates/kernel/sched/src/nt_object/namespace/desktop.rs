//! Desktop publication in the existing object namespace; no private name map.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DesktopPublishError { InvalidPath, WrongType, WrongStation, ParentMissing, NoMemory, IdExhausted }

fn next_id() -> Result<u64, DesktopPublishError> {
    let namespace = OBJECT_NAMESPACE.lock();
    namespace.next_id.fetch_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(1)).map_err(|_| DesktopPublishError::IdExhausted)
}
/// Trusted bootstrap uses the same namespace allocator and publication rules. # C: O(namespace + path)
pub fn create_window_station(path: &str) -> Result<(Arc<NtObject>, NamedObjectState), DesktopPublishError> {
    publish_window_station(path, NtObject::new(NtObjectType::WindowStation, next_id()?))
}
/// Create/reopen under an already-authorized canonical station. # C: O(namespace + path)
pub fn create_desktop(path: &str, station: Arc<NtObject>) -> Result<(Arc<NtObject>, NamedObjectState), DesktopPublishError> {
    let object = NtObject::new_desktop(next_id()?, station).map_err(|_| DesktopPublishError::WrongType)?;
    publish_desktop(path, object)
}

/// Publish/reopen a station below a canonical directory. # C: O(namespace + path)
pub fn publish_window_station(path: &str, object: Arc<NtObject>) -> Result<(Arc<NtObject>, NamedObjectState), DesktopPublishError> {
    publish(path, object, NtObjectType::WindowStation)
}
/// Publish/reopen a desktop below its exact canonical station. # C: O(namespace + path)
pub fn publish_desktop(path: &str, object: Arc<NtObject>) -> Result<(Arc<NtObject>, NamedObjectState), DesktopPublishError> {
    publish(path, object, NtObjectType::Desktop)
}
fn publish(path: &str, object: Arc<NtObject>, kind: NtObjectType) -> Result<(Arc<NtObject>, NamedObjectState), DesktopPublishError> {
    path_components(path).map_err(|_| DesktopPublishError::InvalidPath)?;
    if object.kind() != kind { return Err(DesktopPublishError::WrongType); }
    let parent_path = parent(path).ok_or(DesktopPublishError::InvalidPath)?;
    let station = if kind == NtObjectType::Desktop {
        Some(object.desktop().ok_or(DesktopPublishError::WrongType)?.station())
    } else { None };
    let mut owned = String::new(); owned.try_reserve_exact(path.len()).map_err(|_| DesktopPublishError::NoMemory)?; owned.push_str(leaf(path));
    let mut trail: Trail = Vec::new();
    trail.push(Arc::clone(&object));
    let mut namespace = OBJECT_NAMESPACE.lock(); seed(&mut namespace);
    let parent = find(&mut namespace, &NsName::Absolute(parent_path.into()), true, &mut trail).ok_or(DesktopPublishError::ParentMissing)?;
    trail.push(Arc::clone(&parent));
    if let Some(station) = station.as_ref() {
        if !Arc::ptr_eq(station, &parent) { return Err(DesktopPublishError::WrongStation); }
    } else if parent.kind() != NtObjectType::Directory { return Err(DesktopPublishError::ParentMissing); }
    trail.push(station.unwrap_or_else(|| Arc::clone(&parent)));
    if let Some(existing) = tree::child(&mut namespace, &parent, &owned, true) {
        let state = if existing.kind() == kind { NamedObjectState::Existing } else { NamedObjectState::TypeMismatch };
        return Ok((existing, state));
    }
    tree::link(&mut namespace, &parent, owned, &object, false);
    Ok((object, NamedObjectState::Created))
}

/// Remove a closing desktop's name so no process can open it again; holders
/// of the object keep it. False when it had no name. # C: O(siblings)
pub fn unlink_desktop(object: &NtObject) -> bool {
    if object.kind() != NtObjectType::Desktop { return false; }
    let released = { let mut namespace = OBJECT_NAMESPACE.lock(); tree::unlink(&mut namespace, object) };
    released.0.is_some()
}

#[cfg(test)]
#[path="desktop/tests.rs"] mod tests;
