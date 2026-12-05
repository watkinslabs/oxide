//! Name resolution of an NT key open or create (`31ac§3`): the target the
//! object attributes name and the link reparses the registry service
//! answers. A reparse names an absolute object path (the link's target, then
//! the elements after the link), which is classified and looked up afresh,
//! as the object manager restarts a lookup that reached a symbolic link.

use super::*;

/// Where one open or create is sent.
pub(super) struct KeyTarget {
    pub root: u8,
    pub relative: Option<Arc<sched::nt_object::NtRegistryKey>>,
    pub name: Name,
    pub transport: Arc<dyn sched::nt_object::NtRegistryTransport>,
    /// `REG_OPTION_OPEN_LINK` when the attributes carry `OBJ_OPENLINK`.
    pub open_link: u32,
}

impl KeyTarget {
    pub(super) fn transact(&self, frame: &[u8]) -> Option<Reply> { decode_reply(&self.transport.transact(frame)?) }

    /// Service handle the name is relative to. # C: O(1)
    pub(super) fn remote(&self) -> Option<u64> { self.relative.as_ref().map(|key| key.remote()) }

    /// Exchange `frame(self)`, and for each reparse the same request for
    /// the name it names (`resolve_reparse`). # C: O(links) exchanges
    pub(super) fn resolve(self, frame: impl Fn(&KeyTarget) -> Vec<u8>) -> Result<(Reply, KeyTarget), u64> {
        let own = sched::live::current().map(|current| own_sid(&current)).unwrap_or_default();
        resolve_reparse(self, &own, |target| target.transact(&frame(target)), |previous, root, name| {
            crate::wintrace::registry(b"reparse", u64::from(root), u64::from(previous.open_link), 0, &name.to_string_lossy());
            // A reparse continues on the connection the lookup started on.
            Some(KeyTarget { root, relative: None, name, transport: Arc::clone(&previous.transport), open_link: previous.open_link })
        })
    }
}

/// Text SID of the caller's account, which names its own hive below
/// `\Registry\User`. # C: O(1)
pub(super) fn own_sid(current: &sched::Task) -> alloc::string::String {
    use alloc::string::ToString;
    sched::nt_object::process_token(current).user_sid().to_string()
}

/// Target of an `OBJECT_ATTRIBUTES` at `attributes` (`nt_registry_request`).
/// # C: O(name)
pub(super) fn key_name(attributes: u64, current: &sched::Task) -> Result<KeyTarget, u64> {
    use crate::nt_registry_request::{key_attributes, key_start, KeyStart, OBJECT_ATTRIBUTES_BYTES};
    let mut bytes = [0u8; OBJECT_ATTRIBUTES_BYTES];
    if uaccess::copy_from_user(&mut bytes, attributes).is_err() { return Err(STATUS_ACCESS_VIOLATION); }
    let record = key_attributes(&bytes)?;
    let open_link = crate::nt_registry_request::create_options(0, record.attributes);
    let Some(units) = read_unicode_units(record.object_name) else { return Err(STATUS_INVALID_PARAMETER); };
    let name = Name::from_utf16(&units);
    match key_start(record.root, &name, &own_sid(current))? {
        KeyStart::Hive { root, name } => Ok(KeyTarget { root, relative: None, name, transport: current_transport().ok_or(STATUS_UNSUCCESSFUL)?, open_link }),
        KeyStart::Below { handle, name } => {
            let Some(relative) = remote_key(current, handle as u32, 0) else { return Err(STATUS_INVALID_HANDLE); };
            let transport = relative.transport();
            Ok(KeyTarget { root: syscall::registry_path::ROOT_MACHINE, relative: Some(relative), name, transport, open_link })
        }
    }
}

/// Kernel-internal open of `path` below predefined `root` in the calling
/// process's registry, following links. # C: O(links) exchanges
pub(super) fn open_internal(root: u8, path: &NameStr, access: u32) -> Result<Reply, u64> {
    open_internal_on(current_transport().ok_or(STATUS_UNSUCCESSFUL)?, root, path, access)
}

/// `open_internal` on an explicit connection. # C: O(links) exchanges
pub(super) fn open_internal_on(transport: Arc<dyn sched::nt_object::NtRegistryTransport>, root: u8, path: &NameStr, access: u32) -> Result<Reply, u64> {
    let target = KeyTarget { root, relative: None, name: Name::from(path), transport, open_link: 0 };
    Ok(target.resolve(|target| frame_open(target.root, target.remote(), &target.name, access, 0))?.0)
}
