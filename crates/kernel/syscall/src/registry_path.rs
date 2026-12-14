//! Where one NT key path lands in the registry the owner keeps.
//!
//! The owner holds the machine hive, the class registrations, the user hive
//! list (`\Registry\User` with `.Default`) and the caller's own user hive; a
//! caller names a key by an absolute object path, or relative to a key it
//! already holds. Which hive a path selects, and the status a path that
//! selects none earns, are decided here.

use alloc::borrow::ToOwned;
use crate::registry_name::{Name, NameStr};

/// Hive selector on the wire to the registry owner.
pub const ROOT_MACHINE: u8 = 0;
pub const ROOT_CURRENT_USER: u8 = 1;
pub const ROOT_CLASSES: u8 = 2;
/// The user hive list, `\Registry\User`: `.Default` and every account's
/// registration.
pub const ROOT_USERS: u8 = 3;

const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
const STATUS_OBJECT_PATH_NOT_FOUND: u64 = 0xc000_003a;
const STATUS_OBJECT_PATH_SYNTAX_BAD: u64 = 0xc000_003b;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;

const SEPARATOR: u8 = b'\\';
const NAMESPACE: &str = "registry";
const MACHINE: &str = "machine";
const USER: &str = "user";
const CLASSES: &str = "software\\classes";

/// Admit a path given relative to a key the caller already holds. Such a path
/// must not restate the object namespace it is already inside.
/// # C: O(path.len())
pub fn classify_relative(path: &NameStr) -> Result<Name, u64> {
    if path.starts_with_separator() { return Err(STATUS_OBJECT_PATH_SYNTAX_BAD); }
    collapse(path)
}

/// Select the hive one absolute path names, and the path within it, for a
/// caller whose user SID is `own_sid` (text). The caller's spelling is
/// preserved: only the leading components that select the hive are matched
/// without regard to case.
/// # C: O(path.len())
pub fn classify_absolute(path: &NameStr, own_sid: &str) -> Result<(u8, Name), u64> {
    if !path.starts_with_separator() { return Err(STATUS_OBJECT_PATH_SYNTAX_BAD); }
    if path.as_bytes() == b"\\" { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
    // The registry root is an entry of the root directory, which refuses an
    // empty element; once inside the registry, runs of separators after an
    // element name the next element.
    let rest = path.tail(1);
    if rest.starts_with_separator() { return Err(STATUS_OBJECT_NAME_INVALID); }
    let (head, tail) = split_component(rest);
    if head.eq_ignore_ascii_case("Device") { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
    if !head.eq_ignore_ascii_case(NAMESPACE) { return Err(missing(tail.filter(|tail| !tail.is_empty()))); }
    if head.eq_ignore_ascii_case(NAMESPACE) && tail.is_none_or(|tail| tail.as_bytes().iter().all(|byte| *byte == SEPARATOR)) {
        return Ok((ROOT_MACHINE, Name::new()));
    }
    let Some(tail) = tail.filter(|tail| !tail.is_empty()) else { return Err(STATUS_OBJECT_NAME_NOT_FOUND); };
    // An empty element straight after the root is a name the root lacks.
    if tail.starts_with_separator() { return Err(STATUS_OBJECT_NAME_NOT_FOUND); }
    let tail = collapse(tail)?;
    let tail = tail.as_name();
    let (hive, tail) = split_component(tail);
    if hive.eq_ignore_ascii_case(MACHINE) {
        let Some(tail) = tail else { return Ok((ROOT_MACHINE, Name::new())); };
        // One hive holds the class registrations that the machine hive also
        // exposes beneath its software key; both spellings name it.
        if tail.eq_ignore_ascii_case(CLASSES) { return Ok((ROOT_CLASSES, Name::new())); }
        return match strip_prefix_folded(tail, CLASSES) {
            Some(within) => Ok((ROOT_CLASSES, within.to_owned())),
            None => Ok((ROOT_MACHINE, tail.to_owned())),
        };
    }
    if hive.eq_ignore_ascii_case(USER) {
        // The component after the user hive selects a hive: the caller's
        // own SID its account hive, `.Default` the default user hive; no
        // other account's hive is reachable, as the object server serves
        // only its own user.
        let Some(tail) = tail else { return Ok((ROOT_USERS, Name::new())); };
        let (selector, within) = split_component(tail);
        if selector.eq_ignore_ascii_case(own_sid) { return Ok((ROOT_CURRENT_USER, within.map_or_else(Name::new, ToOwned::to_owned))); }
        if selector.eq_ignore_ascii_case(DEFAULT_USER) { return Ok((ROOT_USERS, tail.to_owned())); }
        return Err(missing(within));
    }
    if head.eq_ignore_ascii_case("Device") { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
    Err(missing(tail))
}

/// Object name of the key whose service-side spelling is `display`
/// (`HKLM\Software\X`, `HKCU\Software`, `HKU\.Default`): the registry
/// root, the machine hive, the user hive list, or the caller's own hive by
/// its SID `own_sid`, then the key's own components in their stored case.
/// # C: O(display.len())
pub fn nt_key_path(display: &NameStr, own_sid: &str) -> Name {
    let (root, rest) = display.split_once_separator().map_or((display, None), |(root, rest)| (root, Some(rest)));
    let mut path = Name::from(REGISTRY_ROOT);
    if root.eq_ignore_ascii_case(SERVICE_USER_ROOT) {
        path.push_str(USER_HIVE);
        path.push_separator(); path.push_str(own_sid);
    } else if root.eq_ignore_ascii_case(SERVICE_USERS_ROOT) { path.push_str(USER_HIVE); }
    else { path.push_str(MACHINE_HIVE); }
    if let Some(rest) = rest { path.push_separator(); path.push(rest); }
    path
}

/// Leaf name of the key `display` names: its last component, or for a hive
/// root the name its registry parent knows it by. # C: O(display.len())
pub fn key_leaf(display: &NameStr, own_sid: &str) -> Name {
    match display.rsplit_once_separator() {
        Some((_, leaf)) => leaf.to_owned(),
        None if display.eq_ignore_ascii_case(SERVICE_USER_ROOT) => Name::from(own_sid),
        None if display.eq_ignore_ascii_case(SERVICE_USERS_ROOT) => Name::from(&USER_HIVE[1..]),
        None => Name::from(&MACHINE_HIVE[1..]),
    }
}

/// Registry root object and its two hive children, as the object server
/// spells them.
const REGISTRY_ROOT: &str = "\\REGISTRY";
const MACHINE_HIVE: &str = "\\Machine";
const USER_HIVE: &str = "\\User";
/// Service-side spelling of the current user's hive root.
const SERVICE_USER_ROOT: &str = "HKCU";
/// Service-side spelling of the user hive list.
const SERVICE_USERS_ROOT: &str = "HKU";
/// The default user hive's name below `\Registry\User`.
pub const DEFAULT_USER: &str = ".Default";

/// A component that names nothing is a missing path when more path follows it
/// and a missing name when it is the last thing the caller asked for.
fn missing(tail: Option<&NameStr>) -> u64 {
    if tail.is_some() { STATUS_OBJECT_PATH_NOT_FOUND } else { STATUS_OBJECT_NAME_NOT_FOUND }
}

/// The key path `path` names, element by element: a run of separators after
/// an element ends it, trailing ones included (they name the key before
/// them, for an open and a create alike). An element longer than a key name
/// may be is an invalid parameter. # C: O(path.len())
fn collapse(path: &NameStr) -> Result<Name, u64> {
    let mut out = Name::new();
    for element in path.split_separator().filter(|element| !element.is_empty()) {
        if element.unit_count() > MAX_KEY_NAME_UNITS { return Err(STATUS_INVALID_PARAMETER); }
        if !out.is_empty() { out.push_separator(); }
        out.push(element);
    }
    Ok(out)
}

/// Longest key name element, in UTF-16 units.
const MAX_KEY_NAME_UNITS: usize = 256;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;

fn split_component(path: &NameStr) -> (&NameStr, Option<&NameStr>) {
    match path.split_once_separator() { Some((head, tail)) => (head, Some(tail)), None => (path, None) }
}

/// The rest after ASCII `prefix` (matched without regard to ASCII case, as
/// no other unit lowers into ASCII) and one separator. # C: O(prefix)
fn strip_prefix_folded<'a>(path: &'a NameStr, prefix: &str) -> Option<&'a NameStr> {
    let bytes = path.as_bytes();
    let boundary = prefix.len() + 1;
    if bytes.len() <= boundary || bytes[prefix.len()] != SEPARATOR || !bytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()) { return None; }
    Some(path.tail(boundary))
}

#[cfg(test)]
#[path = "registry_path/tests.rs"]
mod tests;
