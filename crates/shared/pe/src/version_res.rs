//! Version-resource reading (`VS_VERSIONINFO`): the `CompanyName` string of
//! the first `StringFileInfo` table, as module load order reads it.
//! Each block is `len u16, val_len u16, type u16, key WCHAR[]\0`, padded to
//! four bytes, then the value (WCHARs when `type` is nonzero), padded, then
//! its child blocks; siblings start at the next four-byte boundary.

use alloc::vec::Vec;

/// `VS_FIXEDFILEINFO.dwSignature`.
const FIXED_FILE_INFO_SIGNATURE: u32 = 0xfeef_04bd;
/// Bytes of `VS_FIXEDFILEINFO`.
const FIXED_FILE_INFO_BYTES: u16 = 52;
/// Fixed header: `len`, `val_len`, `type`.
const HEADER: usize = 6;
const STRING_FILE_INFO: &str = "StringFileInfo";
const COMPANY_NAME: &str = "CompanyName";

/// What a version resource says about the module's vendor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Company {
    /// The image carries no version resource.
    Absent,
    /// The resource is malformed or names no company.
    Unknown,
    /// The `CompanyName` value, UTF-16, one trailing NUL removed.
    Name(Vec<u16>),
}

/// One validated block within `[.., end)`.
struct Entry { key: (usize, usize), val_len: u16, kind: u16, value: usize, child: usize, next: usize }

fn u16at(b: &[u8], at: usize) -> Option<u16> { Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?)) }

/// Validate the block at `at`, bounded by `end`. # C: O(key)
fn entry(b: &[u8], at: usize, end: usize) -> Option<Entry> {
    if at.checked_add(HEADER + 2)? > end || end > b.len() { return None; }
    let len = u16at(b, at)? as usize;
    if at + len > end { return None; }
    let mut chars = 0usize;
    while u16at(b, at + HEADER + 2 * chars)? != 0 {
        if HEADER + 2 * (chars + 1) > len { return None; }
        chars += 1;
    }
    let header = (HEADER + 2 * (chars + 1) + 3) & !3;
    let val_len = u16at(b, at + 2)?; let kind = u16at(b, at + 4)?;
    let value_bytes = val_len as usize * if kind != 0 { 2 } else { 1 };
    if header + value_bytes > len { return None; }
    Some(Entry { key: (at + HEADER, chars), val_len, kind, value: at + header,
        child: at + header + ((value_bytes + 3) & !3), next: at + ((len + 3) & !3) })
}

fn key_is(b: &[u8], entry: &Entry, name: &str) -> bool {
    let (at, chars) = entry.key;
    chars == name.len() && name.bytes().enumerate().all(|(i, c)| u16at(b, at + 2 * i)
        .is_some_and(|unit| unit < 0x80 && (unit as u8).eq_ignore_ascii_case(&c)))
}

/// The child of `parent` whose key is `name`, caselessly. # C: O(children)
fn find_key(b: &[u8], parent: &Entry, name: &str) -> Option<Entry> {
    let mut child = entry(b, parent.child, parent.next)?;
    while !key_is(b, &child, name) { child = entry(b, child.next, parent.next)?; }
    Some(child)
}

/// The vendor `resource` (an image's `RT_VERSION` data) names. # C: O(resource)
pub fn company(resource: &[u8]) -> Company {
    if resource.is_empty() { return Company::Absent; }
    company_name(resource).map_or(Company::Unknown, Company::Name)
}

fn company_name(b: &[u8]) -> Option<Vec<u16>> {
    let root = entry(b, 0, b.len())?;
    if root.val_len < FIXED_FILE_INFO_BYTES { return None; }
    let signature = u32::from_le_bytes(b.get(root.value..root.value + 4)?.try_into().ok()?);
    if signature != FIXED_FILE_INFO_SIGNATURE { return None; }
    let strings = find_key(b, &root, STRING_FILE_INFO)?;
    // The first table, usually "040904B0".
    let table = entry(b, strings.child, strings.next)?;
    let company = find_key(b, &table, COMPANY_NAME)?;
    if company.kind == 0 || company.val_len == 0 { return None; }
    let mut name: Vec<u16> = (0..company.val_len as usize).map(|i| u16at(b, company.value + 2 * i)).collect::<Option<_>>()?;
    if name.last() == Some(&0) { name.pop(); }
    Some(name)
}

#[cfg(test)]
#[path = "tests/version_res.rs"]
mod tests;
