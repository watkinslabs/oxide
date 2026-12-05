//! Name resolution of an NT key open or create (`31ac§3`): the target the
//! object attributes name and the link reparses the registry service
//! answers. A reparse names an absolute object path (the link's target, then
//! the elements after the link), which is classified and looked up afresh,
//! as the object manager restarts a lookup that reached a symbolic link.

use super::*;

/// `OBJ_OPENLINK`: open a symbolic link itself.
const OBJ_OPENLINK: u32 = 0x100;

/// Where one open or create is sent.
pub(super) struct KeyTarget {
    pub root: u8,
    pub relative: Option<Arc<sched::nt_object::NtRegistryKey>>,
    pub name: String,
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
        resolve_reparse(self, &own, |target| target.transact(&frame(target)), |previous, root, name| Some(KeyTarget {
            root, relative: None, name, transport: current_transport()?, open_link: previous.open_link }))
    }
}

/// Text SID of the caller's account, which names its own hive below
/// `\Registry\User`. # C: O(1)
pub(super) fn own_sid(current: &sched::Task) -> String {
    use alloc::string::ToString;
    ntsec::Sid::decode(&sched::nt_object::process_token(current).user_sid()).map(|(sid, _)| sid.to_string()).unwrap_or_default()
}

/// Target of an `OBJECT_ATTRIBUTES` at `attributes`. # C: O(name)
pub(super) fn key_name(attributes: u64, current: &sched::Task) -> Result<KeyTarget, u64> {
    let mut bytes = [0u8; 48];
    if uaccess::copy_from_user(&mut bytes, attributes).is_err() { return Err(STATUS_ACCESS_VIOLATION); }
    let Ok(length) = bytes[0..4].try_into().map(u32::from_le_bytes) else { return Err(STATUS_INVALID_PARAMETER); };
    if (length as usize) < bytes.len() { return Err(STATUS_INVALID_PARAMETER); }
    let Ok(root) = bytes[8..16].try_into().map(u64::from_le_bytes) else { return Err(STATUS_INVALID_PARAMETER); };
    let Ok(object_name) = bytes[16..24].try_into().map(u64::from_le_bytes) else { return Err(STATUS_INVALID_PARAMETER); };
    let Ok(flags) = bytes[24..28].try_into().map(u32::from_le_bytes) else { return Err(STATUS_INVALID_PARAMETER); };
    let open_link = if flags & OBJ_OPENLINK != 0 { registry_wire::REG_OPTION_OPEN_LINK } else { 0 };
    let Some(name) = read_unicode_units(object_name).and_then(|units| String::from_utf16(&units).ok()) else { return Err(STATUS_INVALID_PARAMETER); };
    if root == 0 {
        let (hive, within) = syscall::registry_path::classify_absolute(&name, &own_sid(current))?;
        let transport = current_transport().ok_or(STATUS_UNSUCCESSFUL)?;
        return Ok(KeyTarget { root: hive, relative: None, name: within, transport, open_link });
    }
    let Some(relative) = remote_key(current, root as u32, 0) else { return Err(STATUS_INVALID_HANDLE); };
    let transport = relative.transport();
    Ok(KeyTarget { root: syscall::registry_path::ROOT_MACHINE, relative: Some(relative), name: syscall::registry_path::classify_relative(&name)?, transport, open_link })
}

/// Kernel-internal open of `path` below predefined `root` in the calling
/// process's registry, following links. # C: O(links) exchanges
pub(super) fn open_internal(root: u8, path: &str, access: u32) -> Result<Reply, u64> {
    let transport = current_transport().ok_or(STATUS_UNSUCCESSFUL)?;
    let target = KeyTarget { root, relative: None, name: String::from(path), transport, open_link: 0 };
    Ok(target.resolve(|target| frame_open(target.root, target.remote(), &target.name, access, 0))?.0)
}
