//! Registry service frames the NT registry boundary sends and the replies it
//! decodes (`31ac§3`). Pure encoding, testable without a target build.

use alloc::{borrow::ToOwned, vec::Vec};
use syscall::{registry_name::{Name, NameStr}, registry_wire};

/// Longest key or value name a reply may carry, in WTF-8 bytes.
pub(crate) const MAX_REGISTRY_TEXT: usize = 1 << 20;
/// Longest value payload a reply or request may carry.
pub(crate) const MAX_REGISTRY_VALUE: usize = 1 << 24;

/// One decoded service reply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply { Success, Reparse { target: Name, rest: Name }, Handle { handle: u64, granted: u32 }, Created { handle: u64, created: bool, granted: u32 }, Value { kind: u32, data: Vec<u8> }, Keys(Vec<Name>), Values(Vec<(Name, u32, Vec<u8>)>), KeyInfo { name: Name, subkeys: u32, max_subkey: u32, values: u32, max_value_name: u32, max_value_data: u32, class: Name, max_class: u32, modified: u64 }, Bytes(Vec<u8>), Text(Name), Subscription(u64), Token(u64), Failure(u8) }

/// Open `name` below predefined `root`, or below service handle `parent`,
/// asking for `access`; `options` may carry `REG_OPTION_OPEN_LINK`.
/// # C: O(name)
pub(crate) fn frame_open(root: u8, parent: Option<u64>, name: &NameStr, access: u32, options: u32) -> Vec<u8> {
    let mut frame = named(registry_wire::OPEN, registry_wire::OPEN_RELATIVE, root, parent, name);
    frame.extend_from_slice(&access.to_le_bytes()); frame.extend_from_slice(&options.to_le_bytes()); frame
}

/// Create `name` with `options` and `access`; `security` is the creator's
/// self-relative descriptor, empty for none. # C: O(name + descriptor)
pub(crate) fn frame_create(root: u8, parent: Option<u64>, name: &NameStr, options: u32, access: u32, security: &[u8], class: &NameStr) -> Vec<u8> {
    let mut frame = named(registry_wire::CREATE, registry_wire::CREATE_RELATIVE, root, parent, name);
    frame.extend_from_slice(&options.to_le_bytes()); frame.extend_from_slice(&access.to_le_bytes()); put_bytes(&mut frame, security);
    put_text(&mut frame, class); frame
}

fn named(by_root: u8, by_handle: u8, root: u8, parent: Option<u64>, name: &NameStr) -> Vec<u8> {
    let mut frame = Vec::new();
    match parent { Some(key) => { frame.push(by_handle); frame.extend_from_slice(&key.to_le_bytes()); } None => { frame.push(by_root); frame.push(root); } }
    put_text(&mut frame, name); frame
}

/// # C: O(name)
pub(crate) fn frame_query(key: u64, name: &NameStr) -> Vec<u8> { let mut frame = frame_key(registry_wire::QUERY, key); put_text(&mut frame, name); frame }
/// # C: O(name + data)
pub(crate) fn frame_set(key: u64, name: &NameStr, kind: u32, data: &[u8]) -> Vec<u8> {
    let mut frame = frame_key(registry_wire::SET, key); put_text(&mut frame, name); frame.extend_from_slice(&kind.to_le_bytes()); put_bytes(&mut frame, data); frame
}
/// # C: O(name)
pub(crate) fn frame_delete_value(key: u64, name: &NameStr) -> Vec<u8> { let mut frame = frame_key(registry_wire::DELETE_VALUE, key); put_text(&mut frame, name); frame }
/// One operation naming only a handle or watch id. # C: O(1)
pub(crate) fn frame_key(operation: u8, key: u64) -> Vec<u8> { let mut frame = Vec::new(); frame.push(operation); frame.extend_from_slice(&key.to_le_bytes()); frame }
/// # C: O(bytes)
pub(crate) fn frame_load_hive(root: u8, parent: Option<u64>, name: &NameStr, bytes: &[u8]) -> Vec<u8> {
    let mut frame = named(registry_wire::LOAD_HIVE_ROOT, registry_wire::LOAD_HIVE_RELATIVE, root, parent, name); put_bytes(&mut frame, bytes); frame
}
/// # C: O(1)
/// A token pairing a notification stream with this connection. # C: O(1)
pub(crate) fn frame_notify_token() -> Vec<u8> { alloc::vec![registry_wire::NOTIFY_TOKEN] }

pub(crate) fn frame_subscribe(key: u64, filter: u64, subtree: bool) -> Vec<u8> {
    let mut frame = frame_key(registry_wire::SUBSCRIBE, key); frame.extend_from_slice(&filter.to_le_bytes()); frame.push(subtree as u8); frame
}
/// Rename the key `key` to the one element `name`. # C: O(name)
pub(crate) fn frame_rename(key: u64, name: &NameStr) -> Vec<u8> { let mut frame = frame_key(registry_wire::RENAME, key); put_text(&mut frame, name); frame }
/// Unload the hive at `name` below a root or a key. # C: O(name)
pub(crate) fn frame_unload(root: u8, parent: Option<u64>, name: &NameStr) -> Vec<u8> { named(registry_wire::UNLOAD_ROOT, registry_wire::UNLOAD_RELATIVE, root, parent, name) }
/// Set a key's last-write time. # C: O(1)
pub(crate) fn frame_set_write_time(key: u64, time: u64) -> Vec<u8> { let mut frame = frame_key(registry_wire::SET_WRITE_TIME, key); frame.extend_from_slice(&time.to_le_bytes()); frame }
/// Replace a key's contents with a hive's. # C: O(bytes)
pub(crate) fn frame_restore(key: u64, bytes: &[u8]) -> Vec<u8> { let mut frame = frame_key(registry_wire::RESTORE, key); put_bytes(&mut frame, bytes); frame }
/// Query the descriptor parts `info` names. # C: O(1)
pub(crate) fn frame_query_security(key: u64, info: u32) -> Vec<u8> { let mut frame = frame_key(registry_wire::QUERY_SECURITY, key); frame.extend_from_slice(&info.to_le_bytes()); frame }
/// Replace the descriptor parts `info` names with `descriptor`'s. # C: O(descriptor)
pub(crate) fn frame_set_security(key: u64, info: u32, descriptor: &[u8]) -> Vec<u8> {
    let mut frame = frame_query_security(key, info); frame[0] = registry_wire::SET_SECURITY; put_bytes(&mut frame, descriptor); frame
}

/// `frame` run as the caller's token: `subject` is its byte form
/// (`ntsec::Subject::encode`). # C: O(subject + frame)
pub(crate) fn frame_as(subject: &[u8], frame: &[u8]) -> Vec<u8> {
    let mut enclosed = alloc::vec![registry_wire::AS_SUBJECT]; put_bytes(&mut enclosed, subject); put_bytes(&mut enclosed, frame); enclosed
}

fn put_text(frame: &mut Vec<u8>, text: &NameStr) { put_bytes(frame, text.as_bytes()); }
fn put_bytes(frame: &mut Vec<u8>, bytes: &[u8]) { frame.extend_from_slice(&(bytes.len() as u32).to_le_bytes()); frame.extend_from_slice(bytes); }

/// Decode one service reply; a frame of the wrong length for its kind, an
/// over-bound count or trailing bytes decode as nothing. # C: O(frame)
pub(crate) fn decode_reply(frame: &[u8]) -> Option<Reply> {
    match *frame.first()? {
        registry_wire::RESPONSE_SUCCESS if frame.len() == 1 => Some(Reply::Success),
        registry_wire::RESPONSE_HANDLE if frame.len() == 13 => Some(Reply::Handle { handle: u64::from_le_bytes(frame[1..9].try_into().ok()?), granted: u32::from_le_bytes(frame[9..13].try_into().ok()?) }),
        registry_wire::RESPONSE_CREATED if frame.len() == 14 && frame[9] <= 1 => Some(Reply::Created { handle: u64::from_le_bytes(frame[1..9].try_into().ok()?), created: frame[9] == 1, granted: u32::from_le_bytes(frame[10..14].try_into().ok()?) }),
        registry_wire::RESPONSE_VALUE => { let kind = u32::from_le_bytes(frame.get(1..5)?.try_into().ok()?); let length = u32::from_le_bytes(frame.get(5..9)?.try_into().ok()?) as usize; if length > MAX_REGISTRY_VALUE || frame.len() != 9 + length { return None; } Some(Reply::Value { kind, data: frame[9..].to_vec() }) },
        registry_wire::RESPONSE_KEYS => { let mut at = 5; let count = u32::from_le_bytes(frame.get(1..5)?.try_into().ok()?) as usize; if count > 1 << 20 { return None; } let mut keys = Vec::new(); keys.try_reserve_exact(count).ok()?; for _ in 0..count { let length = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?) as usize; at += 4; if length > MAX_REGISTRY_TEXT { return None; } let end = at.checked_add(length)?; keys.push(name_of(frame.get(at..end)?)?); at = end; } if at != frame.len() { return None; } Some(Reply::Keys(keys)) },
        registry_wire::RESPONSE_VALUES => { let mut at = 5; let count = u32::from_le_bytes(frame.get(1..5)?.try_into().ok()?) as usize; if count > 1 << 20 { return None; } let mut values = Vec::new(); values.try_reserve_exact(count).ok()?; for _ in 0..count { let name_len = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?) as usize; at += 4; if name_len > MAX_REGISTRY_TEXT { return None; } let name_end = at.checked_add(name_len)?; let name = name_of(frame.get(at..name_end)?)?; at = name_end; let kind = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?); at += 4; let data_len = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?) as usize; at += 4; if data_len > MAX_REGISTRY_VALUE { return None; } let data_end = at.checked_add(data_len)?; values.push((name, kind, frame.get(at..data_end)?.to_vec())); at = data_end; } if at != frame.len() { return None; } Some(Reply::Values(values)) },
        registry_wire::RESPONSE_KEY_INFO => { let mut at = 1; let length = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?) as usize; at += 4; if length > MAX_REGISTRY_TEXT { return None; } let end = at.checked_add(length)?; let name = name_of(frame.get(at..end)?)?; at = end; let subkeys = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?); at += 4; let max_subkey = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?); at += 4; let values = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?); at += 4; let max_value_name = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?); at += 4; let max_value_data = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?); at += 4; let length = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?) as usize; at += 4; if length > MAX_REGISTRY_TEXT { return None; } let end = at.checked_add(length)?; let class = name_of(frame.get(at..end)?)?; at = end; let max_class = u32::from_le_bytes(frame.get(at..at + 4)?.try_into().ok()?); at += 4; let modified = u64::from_le_bytes(frame.get(at..at + 8)?.try_into().ok()?); at += 8; if at != frame.len() { return None; } Some(Reply::KeyInfo { name, subkeys, max_subkey, values, max_value_name, max_value_data, class, max_class, modified }) },
        registry_wire::RESPONSE_BYTES => { let length = u32::from_le_bytes(frame.get(1..5)?.try_into().ok()?) as usize; if length > MAX_REGISTRY_VALUE || frame.len() != 5 + length { return None; } Some(Reply::Bytes(frame[5..].to_vec())) },
        registry_wire::RESPONSE_TEXT => { let length = u32::from_le_bytes(frame.get(1..5)?.try_into().ok()?) as usize; if length > MAX_REGISTRY_TEXT || frame.len() != 5 + length { return None; } Some(Reply::Text(name_of(&frame[5..])?)) },
        registry_wire::RESPONSE_REPARSE => { let mut at = 1; let target = take_text(frame, &mut at)?; let rest = take_text(frame, &mut at)?; if at != frame.len() { return None; } Some(Reply::Reparse { target, rest }) },
        registry_wire::RESPONSE_SUBSCRIPTION if frame.len() == 9 => Some(Reply::Subscription(u64::from_le_bytes(frame[1..9].try_into().ok()?))),
        registry_wire::RESPONSE_TOKEN if frame.len() == 9 => Some(Reply::Token(u64::from_le_bytes(frame[1..9].try_into().ok()?))),
        registry_wire::RESPONSE_FAILURE if frame.len() == 2 => Some(Reply::Failure(frame[1])),
        _ => None,
    }
}

/// Run `exchange` for `first`, and for each link reparse a reply answers,
/// for the name it names (the link's target, then the elements after the
/// link), classified as an absolute key path for a caller whose user SID is
/// `own_sid`; `reroute` builds that next
/// request. More than `MAX_REPARSE` reparses refuse the name. Returns the
/// last reply and the request that earned it. # C: O(links) exchanges
pub(crate) fn resolve_reparse<T>(first: T, own_sid: &str, mut exchange: impl FnMut(&T) -> Option<Reply>,
    mut reroute: impl FnMut(&T, u8, Name) -> Option<T>) -> Result<(Reply, T), u64> {
    const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
    const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
    let mut request = first;
    for _ in 0..=registry_wire::MAX_REPARSE {
        let reply = exchange(&request).ok_or(STATUS_UNSUCCESSFUL)?;
        let Reply::Reparse { target, rest } = reply else { return Ok((reply, request)); };
        let name = if rest.is_empty() { target } else { let mut name = target; name.push_separator(); name.push(&rest); name };
        let (root, within) = syscall::registry_path::classify_absolute(&name, own_sid)?;
        request = reroute(&request, root, within).ok_or(STATUS_UNSUCCESSFUL)?;
    }
    Err(STATUS_INVALID_PARAMETER)
}

/// A framed name: well-formed WTF-8, any UTF-16 unit sequence. # C: O(bytes)
fn name_of(bytes: &[u8]) -> Option<Name> { NameStr::from_wtf8(bytes).map(ToOwned::to_owned) }

fn take_text(frame: &[u8], at: &mut usize) -> Option<Name> {
    let length = u32::from_le_bytes(frame.get(*at..*at + 4)?.try_into().ok()?) as usize; *at += 4;
    if length > MAX_REGISTRY_TEXT { return None; }
    let end = at.checked_add(length)?; let text = name_of(frame.get(*at..end)?)?; *at = end; Some(text)
}

/// Subkey names of an enumeration reply. A refusal answers its own status,
/// a deleted key `STATUS_KEY_DELETED`; a lost exchange or another reply is
/// `STATUS_UNSUCCESSFUL`. # C: O(1)
pub(crate) fn keys_reply(reply: Option<Reply>) -> Result<Vec<Name>, u64> {
    match reply { Some(Reply::Keys(keys)) => Ok(keys), other => Err(listing_status(other)) }
}

/// Values of an enumeration reply, refused as `keys_reply` is. # C: O(1)
pub(crate) fn values_reply(reply: Option<Reply>) -> Result<Vec<(Name, u32, Vec<u8>)>, u64> {
    match reply { Some(Reply::Values(values)) => Ok(values), other => Err(listing_status(other)) }
}

fn listing_status(reply: Option<Reply>) -> u64 {
    const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
    match reply { Some(Reply::Failure(code)) => crate::nt_registry_reply::failure_status(code), _ => STATUS_UNSUCCESSFUL }
}

#[cfg(test)]
#[path = "tests/nt_registry_frames.rs"]
mod tests;
