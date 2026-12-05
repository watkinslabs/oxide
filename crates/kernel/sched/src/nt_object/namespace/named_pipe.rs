//! Pipe names below the named-pipe device.
//!
//! The device owns a flat name space: everything after the device prefix,
//! separators included, is one pipe name. A name lives while the pipe has
//! a server instance; creating an instance and dropping the last one are
//! serialised with the namespace lock so a name never outlives its pipe
//! nor is reused while an instance is being admitted.

use super::*;
use super::super::pipe::{uapi::*, NtPipe, NtPipeConfig};

/// The pipe name `path` carries below the device, if any.
pub fn pipe_name(path: &str) -> Option<&str> {
    let device = NAMED_PIPE_DEVICE.len();
    if path.len() <= device + 1 || !equal(&path[..device], NAMED_PIPE_DEVICE) || path.as_bytes()[device] != b'\\' { return None; }
    Some(&path[device + 1..])
}

/// `NtCreateNamedPipeFile` admission against the name: open or create the
/// pipe at `path` and admit one more server instance. Returns the pipe and
/// whether this call created it. # C: O(N_namespace)
pub fn create_pipe_instance(path: &str, config: NtPipeConfig, disposition: u32) -> Result<(Arc<NtPipe>, bool), u32> {
    if !matches!(disposition, FILE_OPEN | FILE_CREATE | FILE_OPEN_IF) { return Err(STATUS_INVALID_PARAMETER); }
    if pipe_name(path).is_none() { return Err(STATUS_OBJECT_NAME_INVALID); }
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    if let Some(entry) = namespace.objects.iter().find(|entry| equal(&entry.path, path)) {
        let Some(pipe) = entry.object.pipe() else { return Err(STATUS_OBJECT_TYPE_MISMATCH); };
        if pipe.config().max_instances <= pipe.instances() { return Err(STATUS_INSTANCE_NOT_AVAILABLE); }
        if pipe.config().sharing != config.sharing || disposition == FILE_CREATE { return Err(STATUS_ACCESS_DENIED); }
        if !pipe.reserve_instance(true) { return Err(STATUS_INSTANCE_NOT_AVAILABLE); }
        return Ok((pipe, false));
    }
    if disposition == FILE_OPEN { return Err(STATUS_OBJECT_NAME_NOT_FOUND); }
    let pipe = Arc::new(NtPipe::new(config));
    pipe.reserve_instance(false);
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    namespace.objects.push(NamedObject { path: path.into(), object: NtObject::new_named_pipe(id, Arc::clone(&pipe)), permanent: false });
    Ok((pipe, true))
}

/// Name `pipe` is published under below the device, while it is
/// published. # C: O(N_namespace)
pub fn published_pipe_name(pipe: &Arc<NtPipe>) -> Option<String> {
    let namespace = OBJECT_NAMESPACE.lock();
    let entry = namespace.objects.iter().find(|entry| entry.object.pipe().is_some_and(|named| Arc::ptr_eq(&named, pipe)))?;
    pipe_name(&entry.path).map(String::from)
}

/// Drop one server instance; the last one unpublishes the name. # C: O(N_namespace)
pub fn release_pipe_instance(pipe: &Arc<NtPipe>) {
    let mut namespace = OBJECT_NAMESPACE.lock();
    if pipe.release_instance() != 0 { return; }
    if let Some(index) = namespace.objects.iter().position(|entry|
        entry.object.pipe().is_some_and(|named| Arc::ptr_eq(&named, pipe))) {
        namespace.objects.remove(index);
    }
}
