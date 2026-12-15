//! The process's font list: built once, on first use, the way the
//! reference's font owner builds it at initialization, then grown and
//! shrunk by font resources. The one source the font family enumerates,
//! selects, realizes and reports files from.
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use super::face_bytes::FaceBytes;
use super::font_list::FontList;
use super::native::font_height::{table, word};
pub(super) use super::font_list::Face;

static LIST: OnceLock<Mutex<FontList>> = OnceLock::new();
/// The resolution the code-page defaults are chosen for.
const SCREEN_DPI: u32 = 96;

/// The list, built on first use. # C: O(1) after the first call, O(font files) on it
pub(super) fn list() -> MutexGuard<'static, FontList> {
    let list = LIST.get_or_init(|| Mutex::new(build()));
    list.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(all(target_arch = "x86_64", not(test)))]
fn build() -> FontList {
    let (ansi, oem) = super::codepage::process_codepages();
    super::font_init::build(&mut super::nt_fonts::NtFontRegistry, &super::font_init::Folders::installed(), ansi, oem, SCREEN_DPI)
}

/// Hosted builds and architectures without the registry door list the
/// installed system faces against an empty registry.
#[cfg(any(not(target_arch = "x86_64"), test))]
fn build() -> FontList {
    let folders = super::font_init::Folders { windows: Default::default(), data: Default::default(), system: test_dirs() };
    super::font_init::build(&mut super::font_init::MemoryRegistry::default(), &folders, 1252, 437, SCREEN_DPI)
}

#[cfg(test)]
fn test_dirs() -> Vec<std::path::PathBuf> { vec![std::path::PathBuf::from("/usr/share/fonts/liberation-mono-fonts")] }
#[cfg(all(not(test), not(target_arch = "x86_64")))]
fn test_dirs() -> Vec<std::path::PathBuf> { super::font_init::Folders::installed().system }

fn name_records(bytes: &[u8], id: u16) -> Option<Vec<(u16, Vec<u16>)>> {
    let table = table(bytes, b"name")?;
    let count = word(table, 2)? as usize;
    let start = word(table, 4)? as usize;
    let entries = table.get(6..6usize.checked_add(count.checked_mul(12)?)?)?;
    let mut records = Vec::new();
    for entry in entries.chunks_exact(12).filter(|e| word(e, 0) == Some(3) && word(e, 6) == Some(id)) {
        let offset = start.checked_add(word(entry, 10)? as usize)?;
        let data = table.get(offset..offset.checked_add(word(entry, 8)? as usize)?)?;
        if data.len() % 2 != 0 { continue; }
        records.push((word(entry, 4)?, data.chunks_exact(2).map(|unit| u16::from_be_bytes([unit[0], unit[1]])).collect()));
    }
    (!records.is_empty()).then_some(records)
}

/// Read a UTF-16 name-table string, preferring the English entry. # C: O(name table)
pub(super) fn face_name(bytes: &[u8], id: u16) -> Option<Vec<u16>> {
    name_records(bytes, id)?.into_iter().max_by_key(|(language, _)| match *language { 0x409 => 2, 0 => 1, _ => 0 }).map(|(_, name)| name)
}

/// A family alias is secondary only when the file has an explicit English family record. # C: O(name table)
pub(super) fn english_secondary_face_name(bytes: &[u8], id: u16) -> Option<Vec<u16>> {
    let records = name_records(bytes, id)?;
    records.iter().any(|(language, _)| *language == 0x409).then(|| {
        records.into_iter().filter(|(language, _)| *language != 0x409 && *language != 0)
            .min_by_key(|(language, _)| *language).map(|(_, name)| name)
    })?
}

/// Add a font resource file; the faces added, 0 when it holds none. A file
/// already listed takes another reference. # C: O(faces * file faces)
pub(super) fn install_file(path: &std::path::Path, resource_flags: u32) -> u32 {
    let added = super::font_init::add_file(&mut list(), path, true, resource_flags);
    if added != 0 { super::select::invalidate_cache(); }
    added
}

/// Add faces from caller memory under a fresh token; the token and the
/// faces added. # C: O(faces * file faces)
pub(super) fn install_memory(bytes: Vec<u8>) -> Option<(u32, u32)> {
    let metas = super::face_meta::parse(&bytes, true);
    if metas.is_empty() { return None; }
    let mut list = list();
    let token = list.next_realization();
    let added = list.add(metas, Arc::new(FaceBytes::Owned(bytes)), &[], 0, token, 0);
    drop(list);
    super::select::invalidate_cache();
    Some((token, added))
}

/// Drop one reference to a file's faces; the last reference removes them. # C: O(faces)
pub(super) fn uninstall_path(path: &str, resource_flags: u32) -> bool {
    let removed = list().remove_path(&path.encode_utf16().collect::<Vec<u16>>(), resource_flags);
    if removed { super::select::invalidate_cache(); }
    removed
}

/// Drop a memory installation by its token. # C: O(faces)
pub(super) fn uninstall_memory(token: u32) -> bool {
    let removed = list().remove_memory(token);
    if removed { super::select::invalidate_cache(); }
    removed
}

/// Every listed face in list order. # C: O(faces log faces)
pub(super) fn faces() -> Vec<Face> { list().faces() }

/// The listed face for one realization handle. # C: O(faces)
pub(super) fn face(handle: u32) -> Option<Face> { list().face(handle) }

/// A realization counter that only ever increases, as the caller observes. # C: O(1)
pub(super) fn next_realization() -> u32 { list().next_realization() }

/// The face a size-only request of one weight and slant selects. # C: O(faces)
#[cfg(test)]
pub(super) fn realized(weight: i32, italic: u32) -> Option<Face> {
    super::native::selected_font(16, weight, italic).map(|realized| realized.face.clone())
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
