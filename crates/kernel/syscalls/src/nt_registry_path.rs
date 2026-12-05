//! Where one NT key path lands in the registry the owner keeps.
//!
//! The owner holds three hives; a caller names a key by an absolute object
//! path, or relative to a key it already holds. Which hive a path selects,
//! and the status a path that selects none earns, are decided here.

use alloc::string::{String, ToString};

/// Hive selector on the wire to the registry owner.
pub const ROOT_MACHINE: u8 = 0;
pub const ROOT_CURRENT_USER: u8 = 1;
pub const ROOT_CLASSES: u8 = 2;

const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
const STATUS_OBJECT_PATH_NOT_FOUND: u64 = 0xc000_003a;
const STATUS_OBJECT_PATH_SYNTAX_BAD: u64 = 0xc000_003b;

const SEPARATOR: char = '\\';
const NAMESPACE: &str = "registry";
const MACHINE: &str = "machine";
const USER: &str = "user";
const CLASSES: &str = "software\\classes";

/// Admit a path given relative to a key the caller already holds. Such a path
/// must not restate the object namespace it is already inside.
/// # C: O(path.len())
pub fn classify_relative(path: &str) -> Result<String, u64> {
    if path.starts_with(SEPARATOR) { return Err(STATUS_OBJECT_PATH_SYNTAX_BAD); }
    collapse(path)
}

/// Select the hive one absolute path names, and the path within it. The
/// caller's spelling is preserved: only the leading components that select
/// the hive are matched without regard to case.
/// # C: O(path.len())
pub fn classify_absolute(path: &str) -> Result<(u8, String), u64> {
    if !path.starts_with(SEPARATOR) { return Err(STATUS_OBJECT_PATH_SYNTAX_BAD); }
    // The registry root is an entry of the root directory, which refuses an
    // empty element; once inside the registry, runs of separators after an
    // element name the next element.
    if path[1..].starts_with(SEPARATOR) { return Err(STATUS_OBJECT_NAME_INVALID); }
    let rest = &path[1..];
    let (head, tail) = split_component(rest);
    if !head.eq_ignore_ascii_case(NAMESPACE) { return Err(missing(tail.filter(|tail| !tail.is_empty()))); }
    let Some(tail) = tail.filter(|tail| !tail.is_empty()) else { return Err(STATUS_OBJECT_NAME_NOT_FOUND); };
    // An empty element straight after the root is a name the root lacks.
    if tail.starts_with(SEPARATOR) { return Err(STATUS_OBJECT_NAME_NOT_FOUND); }
    let tail = collapse(tail)?;
    let tail = tail.as_str();
    let (hive, tail) = split_component(tail);
    if hive.eq_ignore_ascii_case(MACHINE) {
        let Some(tail) = tail else { return Ok((ROOT_MACHINE, String::new())); };
        // One hive holds the class registrations that the machine hive also
        // exposes beneath its software key; both spellings name it.
        if tail.len() == CLASSES.len() && tail.eq_ignore_ascii_case(CLASSES) { return Ok((ROOT_CLASSES, String::new())); }
        return match strip_prefix_folded(tail, CLASSES) {
            Some(within) => Ok((ROOT_CLASSES, within.to_string())),
            None => Ok((ROOT_MACHINE, tail.to_string())),
        };
    }
    if hive.eq_ignore_ascii_case(USER) {
        // The component after the user hive selects which user; this system
        // serves one, so it selects that one whatever it spells.
        let Some(tail) = tail else { return Ok((ROOT_CURRENT_USER, String::new())); };
        let (_selector, within) = split_component(tail);
        return Ok((ROOT_CURRENT_USER, within.unwrap_or("").to_string()));
    }
    Err(missing(tail))
}

/// Object name of the key whose service-side spelling is `display`
/// (`HKLM\Software\X`, `HKCU\Software`): the registry root, the machine
/// hive or the user's own hive by SID, then the key's own components in
/// their stored case. # C: O(display.len())
pub fn nt_key_path(display: &str, user_uid: u32) -> String {
    let (root, rest) = display.split_once(SEPARATOR).map_or((display, None), |(root, rest)| (root, Some(rest)));
    let mut path = String::from(REGISTRY_ROOT);
    if root.eq_ignore_ascii_case(SERVICE_USER_ROOT) {
        path.push_str(USER_HIVE);
        path.push_str(&alloc::format!("{SEPARATOR}{USER_SID_PREFIX}{user_uid}"));
    } else { path.push_str(MACHINE_HIVE); }
    if let Some(rest) = rest { path.push(SEPARATOR); path.push_str(rest); }
    path
}

/// Leaf name of the key `display` names: its last component, or for a hive
/// root the name its registry parent knows it by. # C: O(display.len())
pub fn key_leaf(display: &str, user_uid: u32) -> String {
    match display.rsplit_once(SEPARATOR) {
        Some((_, leaf)) => leaf.to_string(),
        None if display.eq_ignore_ascii_case(SERVICE_USER_ROOT) => alloc::format!("{USER_SID_PREFIX}{user_uid}"),
        None => MACHINE_HIVE[1..].to_string(),
    }
}

/// Registry root object and its two hive children, as the object server
/// spells them.
const REGISTRY_ROOT: &str = "\\REGISTRY";
const MACHINE_HIVE: &str = "\\Machine";
const USER_HIVE: &str = "\\User";
/// Service-side spelling of the current user's hive root.
const SERVICE_USER_ROOT: &str = "HKCU";
/// SID prefix every local account is published under (`S-1-5-21-<uid>`).
const USER_SID_PREFIX: &str = "S-1-5-21-";

/// A component that names nothing is a missing path when more path follows it
/// and a missing name when it is the last thing the caller asked for.
fn missing(tail: Option<&str>) -> u64 {
    if tail.is_some() { STATUS_OBJECT_PATH_NOT_FOUND } else { STATUS_OBJECT_NAME_NOT_FOUND }
}

/// The key path `path` names, element by element: a run of separators after
/// an element ends it, trailing ones included (they name the key before
/// them, for an open and a create alike). An element longer than a key name
/// may be is an invalid parameter. # C: O(path.len())
fn collapse(path: &str) -> Result<String, u64> {
    let mut out = String::new();
    for element in path.split(SEPARATOR).filter(|element| !element.is_empty()) {
        if element.encode_utf16().count() > MAX_KEY_NAME_UNITS { return Err(STATUS_INVALID_PARAMETER); }
        if !out.is_empty() { out.push(SEPARATOR); }
        out.push_str(element);
    }
    Ok(out)
}

/// Longest key name element, in UTF-16 units.
const MAX_KEY_NAME_UNITS: usize = 256;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;

fn split_component(path: &str) -> (&str, Option<&str>) {
    match path.find(SEPARATOR) { Some(at) => (&path[..at], Some(&path[at + 1..])), None => (path, None) }
}

fn strip_prefix_folded<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let boundary = prefix.len() + 1;
    if path.len() <= boundary || !path.is_char_boundary(boundary) { return None; }
    if !path[..prefix.len()].eq_ignore_ascii_case(prefix) || !path[prefix.len()..].starts_with(SEPARATOR) { return None; }
    Some(&path[boundary..])
}

#[cfg(test)]
#[path = "tests/nt_registry_path.rs"]
mod tests;
