//! Mailslot names below the mailslot device.
//!
//! As below the named-pipe device, everything after the device prefix,
//! separators included, is one name. The mailslot's reading-end object is
//! the named object; the name lives while that object does, which its
//! writers keep alive after the reading end's last handle closes.

use super::*;
use super::super::mailslot::{uapi::MAILSLOT_DEVICE, NtMailslot, NtMailslotEnd, NtMailslotReader};
use super::super::pipe::uapi::{STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_TYPE_MISMATCH};

/// `STATUS_OBJECT_NAME_COLLISION`: a mailslot of that name exists.
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xc000_0035;

/// The mailslot name `path` carries below the device, if any.
pub fn mailslot_name(path: &str) -> Option<&str> {
    let device = MAILSLOT_DEVICE.len();
    if path.len() <= device + 1 || !equal(&path[..device], MAILSLOT_DEVICE) || path.as_bytes()[device] != b'\\' { return None; }
    Some(&path[device + 1..])
}

/// `NtCreateMailslotFile` against the name: publish a new mailslot at
/// `path` and return its reading end's object. An existing name collides:
/// a mailslot is never opened by its creating service. # C: O(N_mailslots)
pub fn create_mailslot(path: &str, slot: NtMailslot, options: u32) -> Result<Arc<NtObject>, u32> {
    let Some(name) = mailslot_name(path) else { return Err(STATUS_OBJECT_NAME_INVALID); };
    let mut trail: Trail = Vec::new();
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    let Some(device) = namespace.mailslot_dir.clone() else { return Err(STATUS_OBJECT_NAME_INVALID); };
    if let Some(existing) = tree::child(&mut namespace, &device, name, true) {
        trail.push(existing);
        return Err(STATUS_OBJECT_NAME_COLLISION);
    }
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    let object = NtObject::new_mailslot_end(id, NtMailslotEnd::Reader(NtMailslotReader::new(Arc::new(slot), options)));
    tree::link(&mut namespace, &device, name.into(), &object, false);
    drop(namespace);
    drop(trail);
    Ok(object)
}

/// `NtCreateMailslotFile` with no name (beside a root directory): a
/// mailslot no open can reach. # C: O(1)
pub fn create_unnamed_mailslot(slot: NtMailslot, options: u32) -> Arc<NtObject> {
    let id = OBJECT_NAMESPACE.lock().next_id.fetch_add(1, Ordering::Relaxed);
    NtObject::new_mailslot_end(id, NtMailslotEnd::Reader(NtMailslotReader::new(Arc::new(slot), options)))
}

/// The mailslot named `path`: its reading end's object.
/// `STATUS_OBJECT_TYPE_MISMATCH` when the name holds something else.
/// # C: O(N_namespace)
pub fn lookup_mailslot(path: &str) -> Result<Option<Arc<NtObject>>, u32> {
    match lookup_named(path) {
        None => Ok(None),
        Some(object) if object.mailslot_end().is_some_and(|end| end.reader().is_some()) => Ok(Some(object)),
        Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
    }
}
