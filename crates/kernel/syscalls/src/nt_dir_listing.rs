//! `NtQueryDirectoryFile` listing: the per-object search snapshot, 8.3
//! aliases, ordering and record emission. Ungated; the gated adapter
//! (`nt_dir_enum`) supplies the directory names and per-entry stat.
//!
//! | step | rule |
//! |---|---|
//! | snapshot | `.`, `..`, then every other entry; kept when the filter matches the name or its 8.3 alias |
//! | order | `.`/`..` first (when kept), rest by upcased UTF-16 units, ties ordinal |
//! | lifetime | taken by the object's first query, or by `RestartScan` with a different non-empty filter; otherwise reused |
//! | restart | rewinds the snapshot position, never the file position |
//! | empty | first snapshot of the object: `NO_SUCH_FILE` (status block untouched); later: `NO_MORE_FILES` |
//! | record | 8-aligned start; header must fit, else stop; a later record's name must fit whole; the first is truncated with `BUFFER_OVERFLOW` |
//! | vanished entry | skipped |

extern crate alloc;
use alloc::{string::String, vec::Vec};
use core::cmp::Ordering;
use sched::nt_object::{DirName, DirSearch};
use crate::nt_dir_query::{matches, upper, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE};
use crate::nt_file_info::NtFileStat;
use crate::nt_file_policy::DirectoryInfoLayout;

pub(crate) const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
pub(crate) const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
pub(crate) const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;
const STATUS_SUCCESS: u64 = 0;
/// Internal: the next record does not fit; the query ends successfully.
const MORE_ENTRIES: u64 = 0x0000_0105;
const RECORD_ALIGN: usize = 8;
/// 8.3 alias limits: base, extension, whole.
const SHORT_BASE: usize = 8;
const SHORT_EXT: usize = 3;
const SHORT_MAX: usize = 12;
const DOT: u16 = b'.' as u16;
/// Characters a DOS 8.3 name never holds.
const INVALID_DOS: &[u8] = b"*?<>|\"+=,;[] ";
/// Alias alphabet for the 15-bit name hash.
const HASH_CHARS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
const HASH_SEED: u16 = 0xbeef;

fn lower(c: u16) -> u16 {
    let Some(ch) = char::from_u32(c as u32) else { return c; };
    let mut low = ch.to_lowercase();
    match (low.next(), low.next()) { (Some(l), None) if (l as u32) <= 0xffff => l as u16, _ => c }
}

/// Whether `name` is already a legal 8.3 name (no alias needed). # C: O(name)
pub(crate) fn legal_8dot3(name: &[u16]) -> bool {
    if name.len() > SHORT_MAX { return false; }
    if name.first() == Some(&DOT) { return name.len() == 1 || (name.len() == 2 && name[1] == DOT); }
    let mut dot = None;
    for (i, &c) in name.iter().enumerate() {
        if c > 0x7f || INVALID_DOS.contains(&(c as u8)) || matches!(c as u8, b':' | b'/' | b'\\') { return false; }
        if c == DOT { if dot.is_some() { return false; } dot = Some(i); }
    }
    match dot { None => name.len() <= SHORT_BASE, Some(d) => d <= SHORT_BASE && name.len() - d > 1 && name.len() - d <= SHORT_EXT + 1 }
}

fn invalid_dos(c: u16) -> bool { c > 0x7f || INVALID_DOS.contains(&(c as u8)) || c == b'~' as u16 || c == DOT }

/// Uppercased 8.3 alias of `name`; empty when `name` is legal 8.3. The
/// alias is the first four valid characters, `~` padding, a 3-character
/// hash of the lowercased name, and the first three characters of the
/// last extension. # C: O(name)
pub(crate) fn short_name(name: &[u16]) -> Vec<u16> {
    if name.is_empty() || legal_8dot3(name) { return Vec::new(); }
    let end = name.len();
    let mut hash = HASH_SEED;
    for p in 0..end - 1 { hash = (hash << 3) ^ (hash >> 5) ^ lower(name[p]) ^ (lower(name[p + 1]) << 8); }
    hash = (hash << 3) ^ (hash >> 5) ^ lower(name[end - 1]);
    let mut p = 0;
    while p < end && name[p] == DOT { p += 1; }
    let mut ext = None;
    for (q, &c) in name.iter().enumerate().take(end - 1).skip(p + 1) { if c == DOT { ext = Some(q); } }
    let mut out = Vec::new();
    let mut left = 4i32;
    for (q, &c) in name.iter().enumerate() {
        if left == 0 || Some(q) == ext { break; }
        if c == DOT { continue; }
        out.push(if invalid_dos(c) { b'_' as u16 } else { c });
        left -= 1;
    }
    while left >= 0 { out.push(b'~' as u16); left -= 1; }
    for shift in [10, 5, 0] { out.push(HASH_CHARS[((hash >> shift) & 0x1f) as usize] as u16); }
    if let Some(e) = ext {
        out.push(DOT);
        for &c in name[e + 1..].iter().take(SHORT_EXT) { out.push(if invalid_dos(c) { b'_' as u16 } else { c }); }
    }
    out.into_iter().map(upper).collect()
}

/// Whether path element `name` has the shape of a generated alias (legal
/// 8.3, at least 8 characters, `~` fifth): only such a name is looked up
/// among the directory's aliases. # C: O(name)
pub(crate) fn names_alias(name: &str) -> bool {
    let units: Vec<u16> = name.encode_utf16().collect();
    units.len() >= 8 && units[4] == b'~' as u16 && legal_8dot3(&units)
}

/// The entry of `entries` whose alias is `alias`, without case. # C: O(entries × name)
pub(crate) fn alias_target<I: IntoIterator<Item = String>>(entries: I, alias: &str) -> Option<String> {
    let want: Vec<u16> = alias.encode_utf16().map(upper).collect();
    entries.into_iter().find(|entry| { let short = short_name(&entry.encode_utf16().collect::<Vec<_>>()); !short.is_empty() && short == want })
}

/// Directory order: upcased UTF-16 units, ties broken ordinally. # C: O(name)
pub(crate) fn compare(a: &str, b: &str) -> Ordering {
    let (ua, ub) = (a.encode_utf16(), b.encode_utf16());
    ua.clone().map(upper).cmp(ub.clone().map(upper)).then_with(|| ua.cmp(ub))
}

/// Snapshot of `entries` (the directory's names in any order, dots
/// included or not) under `mask`. # C: O(n log n × name)
pub(crate) fn snapshot<I: IntoIterator<Item = String>>(entries: I, mask: Option<&[u16]>) -> Vec<DirName> {
    let mut names = Vec::new();
    let admit = |long: String, names: &mut Vec<DirName>| {
        let units: Vec<u16> = long.encode_utf16().collect();
        let short = short_name(&units);
        if let Some(mask) = mask {
            if !matches(&long, mask) && (short.is_empty() || !crate::nt_dir_query::match_units(&short, mask)) { return; }
        }
        names.push(DirName { long, short });
    };
    admit(String::from("."), &mut names);
    admit(String::from(".."), &mut names);
    for name in entries { if name != "." && name != ".." { admit(name, &mut names); } }
    let mut first = 0;
    if names.get(first).is_some_and(|n| n.long == ".") { first += 1; }
    if names.get(first).is_some_and(|n| n.long == "..") { first += 1; }
    names[first..].sort_by(|a, b| compare(&a.long, &b.long));
    names
}

/// Search for one query from the object's stored search, this call's
/// filter (empty = none) and `RestartScan`; `read` snapshots the directory.
/// `Err` = the query's final status (`NO_SUCH_FILE` writes no status block).
/// # C: O(read)
pub(crate) fn begin<F: FnOnce(Option<&[u16]>) -> Vec<DirName>>(stored: Option<DirSearch>, supplied: Option<Vec<u16>>,
        restart: bool, read: F) -> (DirSearch, Result<(), u64>) {
    let supplied = supplied.filter(|mask| !mask.is_empty());
    let fresh = stored.is_none();
    let stored = stored.filter(|search| !(restart && supplied.is_some() && search.mask != supplied));
    let (mut search, status) = match stored {
        Some(search) => (search, Ok(())),
        None => {
            let names = read(supplied.as_deref());
            let status = if !names.is_empty() { Ok(()) } else if fresh { Err(STATUS_NO_SUCH_FILE) } else { Err(STATUS_NO_MORE_FILES) };
            (DirSearch { mask: supplied, names, pos: 0 }, status)
        }
    };
    if restart { search.pos = 0; }
    (search, status)
}

/// One entry's stat-derived fields and reparse tag (0: none).
pub(crate) struct EntryInfo { pub stat: NtFileStat, pub reparse_tag: u32 }

/// Emit records from `search.pos` into a `length`-byte buffer; `info`
/// stats an entry (`None`: vanished, skipped). Returns the bytes the
/// caller copies (`io.Information`) and the status. # C: O(records)
pub(crate) fn fill<F: FnMut(&DirName) -> Option<EntryInfo>>(search: &mut DirSearch, layout: &DirectoryInfoLayout,
        length: usize, single: bool, mut info: F) -> (Vec<u8>, u64) {
    let mut out = Vec::new();
    let mut last: Option<usize> = None;
    let mut status = STATUS_SUCCESS;
    while status == STATUS_SUCCESS && search.pos < search.names.len() {
        status = match info(&search.names[search.pos]) {
            None => STATUS_SUCCESS,
            Some(entry) => put_record(&mut out, &mut last, layout, length, &search.names[search.pos], &entry),
        };
        if status == STATUS_SUCCESS || status == STATUS_BUFFER_OVERFLOW { search.pos += 1; }
        if single && last.is_some() { break; }
    }
    let status = if last.is_none() { STATUS_NO_MORE_FILES } else if status == MORE_ENTRIES { STATUS_SUCCESS } else { status };
    (out, status)
}

fn put_record(out: &mut Vec<u8>, last: &mut Option<usize>, layout: &DirectoryInfoLayout, length: usize,
              name: &DirName, entry: &EntryInfo) -> u64 {
    let start = (out.len() + RECORD_ALIGN - 1) & !(RECORD_ALIGN - 1);
    let header = layout.header;
    if start + header > length { return MORE_ENTRIES; }
    let room = length - start - header;
    let units: Vec<u16> = name.long.encode_utf16().collect();
    let name_len = units.len() * 2;
    if last.is_some() && name_len > room { return MORE_ENTRIES; }
    let copied = name_len.min(room);
    out.resize(start + header + copied, 0);
    let record = &mut out[start..];
    if layout.attributes.is_some() { entry.stat.put_directory(record, layout.file_id); }
    put32(record, layout.name_length, name_len as u32);
    if let Some(at) = layout.ea_size { put32(record, at, entry.reparse_tag); }
    if let Some(at) = layout.reparse_tag { put32(record, at, entry.reparse_tag); }
    if let Some(at) = layout.short_name {
        record[at] = (name.short.len() * 2) as u8;
        for (i, unit) in name.short.iter().enumerate() { record[at + 2 + i * 2..at + 4 + i * 2].copy_from_slice(&unit.to_ne_bytes()); }
    }
    for (i, unit) in units.iter().enumerate().take(copied / 2) {
        record[header + i * 2..header + i * 2 + 2].copy_from_slice(&unit.to_ne_bytes());
    }
    if copied % 2 == 1 { record[header + copied - 1] = units[copied / 2].to_ne_bytes()[0]; }
    if let Some(prev) = *last { let delta = (start - prev) as u32; put32(&mut out[prev..], 0, delta); }
    *last = Some(start);
    if name_len > room { STATUS_BUFFER_OVERFLOW } else { STATUS_SUCCESS }
}

/// Reparse tags of a symbolic link to a directory and of a mount point.
pub(crate) const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xa000_001d;
pub(crate) const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xa000_0003;

/// Reparse tag of an entry named through a link (`is_link`) or not: a
/// link to a directory, else a directory `mount_point` reports one; any
/// other entry none (0). # C: O(mount_point)
pub(crate) fn reparse_tag_of<F: FnOnce() -> bool>(is_link: bool, directory: bool, mount_point: F) -> u32 {
    if is_link { return if directory { IO_REPARSE_TAG_LX_SYMLINK } else { 0 }; }
    if directory && mount_point() { IO_REPARSE_TAG_MOUNT_POINT } else { 0 }
}

/// Directory-query classes outside the record table that NT sizes but
/// refuses: object id, quota, reparse point, with their record sizes.
const FILE_OBJECTID_INFORMATION: (u32, usize) = (29, 72);
const FILE_QUOTA_INFORMATION: (u32, usize) = (32, 56);
const FILE_REPARSE_POINT_INFORMATION: (u32, usize) = (33, 16);

/// Admit `class` with a `length`-byte buffer before the handle is looked
/// at: a record class needs one aligned record with one name character.
/// # C: O(1)
pub(crate) fn admit_class(class: u32, length: u32) -> Result<DirectoryInfoLayout, u64> {
    let length = length as usize;
    if let Some(layout) = crate::nt_file_policy::directory_info_layout(class) {
        let minimum = (layout.header + 2 + RECORD_ALIGN - 1) & !(RECORD_ALIGN - 1);
        return if length < minimum { Err(STATUS_INFO_LENGTH_MISMATCH) } else { Ok(layout) };
    }
    for (refused, size) in [FILE_OBJECTID_INFORMATION, FILE_QUOTA_INFORMATION, FILE_REPARSE_POINT_INFORMATION] {
        if class == refused { return Err(if length != size { STATUS_INFO_LENGTH_MISMATCH } else { STATUS_INVALID_INFO_CLASS }); }
    }
    Err(STATUS_INVALID_INFO_CLASS)
}

fn put32(out: &mut [u8], at: usize, value: u32) { out[at..at + 4].copy_from_slice(&value.to_ne_bytes()); }

#[cfg(test)]
#[path = "tests/nt_dir_listing.rs"]
mod tests;
