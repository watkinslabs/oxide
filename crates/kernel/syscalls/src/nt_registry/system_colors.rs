//! Kernel-internal read of the current user's stored system colours through
//! the process's registry connection; decoding stays with the colour codec.
use super::{close_remote, frame_query, transact, Reply, KEY_QUERY_VALUE};
use ipc::win32_gdi::{system_color_registry as codec, SystemColor, SYSTEM_COLOR_COUNT};
use syscall::registry_wire;

/// Missing key or value, as the registry owner reports it.
const ABSENT: [u8; 2] = [registry_wire::ERROR_MISSING_KEY, registry_wire::ERROR_MISSING_VALUE];

/// Open one current-user key: `Some(None)` when it does not exist, `None`
/// when the registry could not answer at all. # C: one registry exchange
fn open(path: &str) -> Option<Option<u64>> {
    match super::lookup::open_internal(syscall::registry_path::ROOT_CURRENT_USER, syscall::registry_name::NameStr::new(path), KEY_QUERY_VALUE).ok()? {
        Reply::Handle { handle: key, .. } => Some(Some(key)),
        Reply::Failure(code) if ABSENT.contains(&code) => Some(None),
        _ => None,
    }
}

/// # C: one registry exchange
fn query(key: Option<u64>, name: &str) -> Option<alloc::vec::Vec<u8>> {
    match transact(&frame_query(key?, syscall::registry_name::NameStr::new(name))) { Some(Reply::Value { data, .. }) => Some(data), _ => None }
}

/// Every role's stored colour, `None` when the caller has no registry to ask.
/// # C: O(N_roles) registry exchanges; # Sleeps: yes
pub(crate) fn stored_system_colors() -> Option<[Option<u32>; SYSTEM_COLOR_COUNT]> {
    let volatile = open(codec::VOLATILE_COLORS_KEY)?;
    let Some(persistent) = open(codec::COLORS_KEY) else { if let Some(key) = volatile { close_remote(key); } return None; };
    let mut stored = [None; SYSTEM_COLOR_COUNT];
    for (slot, value) in stored.iter_mut().enumerate() {
        let Some(role) = SystemColor::from_index(slot as u32) else { continue; };
        let name = codec::value_name(role);
        let (fresh, saved) = (query(volatile, name), query(persistent, name));
        *value = codec::load_value(fresh.as_deref(), saved.as_deref());
    }
    for key in [volatile, persistent].into_iter().flatten() { close_remote(key); }
    Some(stored)
}
