//! NT file-name syntax of `NtCreateFile`/`NtOpenFile`/`NtQuery*AttributesFile`
//! names, checked before any lookup.
//!
//! | name | status |
//! |---|---|
//! | no root, empty or not `\`-led | `OBJECT_PATH_SYNTAX_BAD` |
//! | no root, `\??\` or `\DosDevices\` with nothing after | `OBJECT_NAME_INVALID` |
//! | device part with control or `*?<>\|"` | `OBJECT_NAME_INVALID` |
//! | device part with `/` (not `unix/`), more follows | `OBJECT_PATH_NOT_FOUND` |
//! | device part with `/`, nothing follows; non-DOS first part with `/` | object-namespace miss |
//! | rooted name led by `\` | `INVALID_PARAMETER` |
//! | empty, `.` or `..` element; NUL; control or `*?<>\|"/` (non-unix) | `OBJECT_NAME_INVALID` |
//!
//! One `\` may follow the device part; a single trailing `\` is legal syntax
//! and is reported so the open can refuse it on a non-directory.

use crate::nt_file_status::{STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND};

pub(crate) const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
pub(crate) const STATUS_OBJECT_PATH_SYNTAX_BAD: u64 = 0xc000_003b;
/// Create option: the name is a binary file id, exempt from name syntax.
pub(crate) const FILE_OPEN_BY_FILE_ID: u32 = 0x0000_2000;

/// Longest single directory entry name, in UTF-16 units.
const MAX_ENTRY_LEN: usize = 255;
/// Characters no NT file-name element may hold (beyond controls and NUL).
const INVALID_NT_CHARS: [char; 6] = ['*', '?', '<', '>', '|', '"'];
/// DOS namespace prefixes: `\??\` exact, `\DosDevices\` without case.
const NT_PREFIX: &str = "\\??\\";
const DOSDEVICES_PREFIX: &str = "\\DosDevices\\";
/// DOS device whose subtree is the Unix namespace.
const UNIX_DEVICE: &str = "unix";

/// What a well-formed name carries into the open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NameSyntax { pub trailing_separator: bool }

/// Check NT file name `name`; `rooted` = `RootDirectory` set. # C: O(name)
pub(crate) fn check(name: &str, rooted: bool) -> Result<NameSyntax, u64> {
    if rooted {
        if name.starts_with('\\') { return Err(STATUS_INVALID_PARAMETER); }
        return check_elements(name, false);
    }
    if !name.starts_with('\\') { return Err(STATUS_OBJECT_PATH_SYNTAX_BAD); }
    // `\\?\` is the Win32 extended-length spelling, not an NT object name;
    // native file services report it as a malformed object name.
    if name.starts_with("\\\\?\\") { return Err(STATUS_OBJECT_NAME_INVALID); }
    let Some(rest) = dos_rest(name) else { return object_name_syntax(name); };
    if rest.is_empty() { return Err(STATUS_OBJECT_NAME_INVALID); }
    let prefix_end = rest.find('\\').unwrap_or(rest.len());
    let prefix = &rest[..prefix_end];
    if prefix.encode_utf16().count() > MAX_ENTRY_LEN { return Err(STATUS_OBJECT_NAME_INVALID); }
    if prefix.chars().any(invalid_char) { return Err(STATUS_OBJECT_NAME_INVALID); }
    let unix = prefix.get(..UNIX_DEVICE.len()).is_some_and(|head| head.eq_ignore_ascii_case(UNIX_DEVICE))
        && (prefix.len() == UNIX_DEVICE.len() || prefix.as_bytes()[UNIX_DEVICE.len()] == b'/');
    let device_len = if unix { UNIX_DEVICE.len() } else { prefix_end };
    if device_len == rest.len() {
        // A plain DOS device; one spelled with `/` names no device, so the
        // object namespace answers and has no such name.
        return if prefix.contains('/') { Err(STATUS_OBJECT_NAME_NOT_FOUND) } else { Ok(NameSyntax::default()) };
    }
    if !unix && prefix.contains('/') { return Err(STATUS_OBJECT_PATH_NOT_FOUND); }
    let mut start = device_len + 1;
    if rest.as_bytes().get(start) == Some(&b'\\') { start += 1; }
    check_elements(rest.get(start..).unwrap_or(""), unix)
}

/// Remainder after a DOS namespace prefix; `None` for a native NT name.
fn dos_rest(name: &str) -> Option<&str> {
    if let Some(rest) = name.strip_prefix(NT_PREFIX) { return Some(rest); }
    let head = name.get(..DOSDEVICES_PREFIX.len())?;
    head.eq_ignore_ascii_case(DOSDEVICES_PREFIX).then(|| &name[DOSDEVICES_PREFIX.len()..])
}

/// A native object-namespace name: no object directory holds a name
/// spelled with `/`, so such a first element misses there.
fn object_name_syntax(name: &str) -> Result<NameSyntax, u64> {
    let body = &name[1..];
    let first_end = body.find('\\');
    if !body[..first_end.unwrap_or(body.len())].contains('/') { return Ok(NameSyntax::default()); }
    Err(if first_end.is_some() { STATUS_OBJECT_PATH_NOT_FOUND } else { STATUS_OBJECT_NAME_NOT_FOUND })
}

fn invalid_char(c: char) -> bool { (c as u32) < 32 || INVALID_NT_CHARS.contains(&c) }

/// Element syntax below the device (or below the root directory).
fn check_elements(path: &str, unix: bool) -> Result<NameSyntax, u64> {
    if path.is_empty() { return Ok(NameSyntax::default()); }
    let trailing = path.ends_with('\\');
    let body = if trailing { &path[..path.len() - 1] } else { path };
    for element in body.split('\\') {
        if element.is_empty() || element == "." || element == ".." { return Err(STATUS_OBJECT_NAME_INVALID); }
        if element.contains('\0') { return Err(STATUS_OBJECT_NAME_INVALID); }
        if !unix && element.chars().any(|c| invalid_char(c) || c == '/') { return Err(STATUS_OBJECT_NAME_INVALID); }
    }
    Ok(NameSyntax { trailing_separator: trailing })
}

#[cfg(test)]
#[path = "tests/nt_file_name_syntax.rs"]
mod tests;
