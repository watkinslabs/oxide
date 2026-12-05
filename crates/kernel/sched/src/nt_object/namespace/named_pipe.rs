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
/// whether this call created it. The device directory holds the pipe's name
/// object while the pipe has a server instance. # C: O(N_pipes)
pub fn create_pipe_instance(path: &str, config: NtPipeConfig, disposition: u32) -> Result<(Arc<NtPipe>, bool), u32> {
    if !matches!(disposition, FILE_OPEN | FILE_CREATE | FILE_OPEN_IF) { return Err(STATUS_INVALID_PARAMETER); }
    let Some(name) = pipe_name(path) else { return Err(STATUS_OBJECT_NAME_INVALID); };
    let mut trail: Trail = Vec::new();
    let mut namespace = OBJECT_NAMESPACE.lock();
    seed(&mut namespace);
    let Some(device) = namespace.pipe_dir.clone() else { return Err(STATUS_OBJECT_NAME_INVALID); };
    trail.push(Arc::clone(&device));
    if let Some(existing) = tree::child(&mut namespace, &device, name, true) {
        trail.push(Arc::clone(&existing));
        let Some(pipe) = existing.pipe() else { return Err(STATUS_OBJECT_TYPE_MISMATCH); };
        if pipe.config().max_instances <= pipe.instances() { return Err(STATUS_INSTANCE_NOT_AVAILABLE); }
        if pipe.config().sharing != config.sharing || disposition == FILE_CREATE { return Err(STATUS_ACCESS_DENIED); }
        if !pipe.reserve_instance(true) { return Err(STATUS_INSTANCE_NOT_AVAILABLE); }
        return Ok((pipe, false));
    }
    if disposition == FILE_OPEN { return Err(STATUS_OBJECT_NAME_NOT_FOUND); }
    let pipe = Arc::new(NtPipe::new(config));
    pipe.reserve_instance(false);
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    let object = NtObject::new_named_pipe(id, Arc::clone(&pipe));
    tree::link(&mut namespace, &device, name.into(), &object, true);
    Ok((pipe, true))
}

/// `NtCreateNamedPipeFile` with no name (beside a root directory): a pipe
/// published under no name, reachable only by an open relative to its
/// server end. # C: O(1)
pub fn create_unnamed_pipe(config: NtPipeConfig, disposition: u32) -> Result<Arc<NtPipe>, u32> {
    if !matches!(disposition, FILE_CREATE | FILE_OPEN_IF) { return Err(STATUS_INVALID_PARAMETER); }
    let pipe = Arc::new(NtPipe::new(config));
    pipe.reserve_instance(false);
    Ok(pipe)
}

fn pipe_object(namespace: &mut Namespace, pipe: &Arc<NtPipe>) -> Option<(String, Arc<NtObject>)> {
    let device = namespace.pipe_dir.clone()?;
    tree::children(namespace, &device).into_iter().find(|(_, object)| object.pipe().is_some_and(|named| Arc::ptr_eq(&named, pipe)))
}

/// Name `pipe` is published under below the device, while it is
/// published. # C: O(N_pipes)
pub fn published_pipe_name(pipe: &Arc<NtPipe>) -> Option<String> {
    let found = { let mut namespace = OBJECT_NAMESPACE.lock(); pipe_object(&mut namespace, pipe) };
    found.map(|(name, _)| name)
}

/// Drop one server instance; the last one unpublishes the name. # C: O(N_pipes)
pub fn release_pipe_instance(pipe: &Arc<NtPipe>) {
    let mut held = None; let mut released = (None, None);
    let mut namespace = OBJECT_NAMESPACE.lock();
    if pipe.release_instance() != 0 { return; }
    if let Some((_, object)) = pipe_object(&mut namespace, pipe) { released = tree::unlink(&mut namespace, &object); held = Some(object); }
    drop(namespace); drop(released); drop(held);
}
