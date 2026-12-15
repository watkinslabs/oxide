//! Building the font list (`31ge§12`), in the reference's order: code-page
//! defaults brought up to date in the registry; the system bitmap fonts the
//! registry names; outline files of the Windows font folder, the runtime's
//! font folder and the system font directories; the registry's font
//! entries not already listed; default families; substitutes; replacements.
use std::path::{Path, PathBuf};
use std::sync::Arc;
use super::face_bytes::FaceBytes;
use super::font_list::{FontList, Subst};
use super::matching::{DEFAULT_FIXED, DEFAULT_SANS, DEFAULT_SERIF};

pub(super) const WINE_FONTS: &str = r"HKCU\Software\Wine\Fonts";
pub(super) const REPLACEMENTS: &str = r"HKCU\Software\Wine\Fonts\Replacements";
pub(super) const HARDWARE_FONTS: &str = r"\Registry\Machine\System\CurrentControlSet\Hardware Profiles\Current\Software\Fonts";
pub(super) const WINNT_FONTS: &str = r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Fonts";
pub(super) const WIN9X_FONTS: &str = r"\Registry\Machine\Software\Microsoft\Windows\CurrentVersion\Fonts";
pub(super) const SUBSTITUTES: &str = r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\FontSubstitutes";
pub(super) const REG_SZ: u32 = 1;
const REG_MULTI_SZ: u32 = 7;
/// The system bitmap font values, in load order.
const SYSTEM_BITMAP_VALUES: [&str; 3] = ["FONTS.FON", "OEMFONT.FON", "FIXEDFON.FON"];
const TRUETYPE_SUFFIX: &str = " (TrueType)";
const DEFAULT_CHARSET: i32 = 1;
/// System font directories, searched recursively, as the font configuration lists them.
const SYSTEM_FONT_DIRS: [&str; 2] = ["/usr/share/fonts", "/usr/local/share/fonts"];
const USER_FONT_DIRS: [&str; 2] = [".local/share/fonts", ".fonts"];
const MAX_DIRECTORY_DEPTH: usize = 8;
/// Windows epoch offset of the Unix epoch, in 100-nanosecond units.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const HUNDRED_NANOS_PER_SECOND: u64 = 10_000_000;

/// The registry as font initialization reads and writes it. Keys are full
/// NT paths, or `HKCU\...` for the token user's hive.
pub(super) trait FontRegistry {
    fn values(&mut self, key: &str) -> Vec<(Vec<u16>, u32, Vec<u8>)>;
    fn value(&mut self, key: &str, name: &str) -> Option<(u32, Vec<u8>)>;
    fn set(&mut self, key: &str, name: &str, kind: u32, data: &[u8]);
    fn delete(&mut self, key: &str, name: &str);

    fn string(&mut self, key: &str, name: &str) -> Option<String> {
        let (kind, data) = self.value(key, name)?;
        (kind == REG_SZ).then(|| utf16_string(&data))
    }
    fn set_string(&mut self, key: &str, name: &str, value: &str) {
        let data: Vec<u8> = value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        self.set(key, name, REG_SZ, &data);
    }
    fn set_dword(&mut self, key: &str, name: &str, value: u32) { self.set(key, name, 4, &value.to_le_bytes()); }
}

/// A `REG_SZ` payload up to its terminator. # C: O(data)
pub(super) fn utf16_string(data: &[u8]) -> String {
    let units: Vec<u16> = data.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).take_while(|u| *u != 0).collect();
    String::from_utf16_lossy(&units)
}

/// Where the font folders are: the Windows font folder, the runtime's own
/// font folder, the system directories and the account's home.
pub(super) struct Folders { pub windows: PathBuf, pub data: PathBuf, pub system: Vec<PathBuf> }

impl Folders {
    pub fn installed() -> Self {
        let mut system: Vec<PathBuf> = SYSTEM_FONT_DIRS.iter().map(PathBuf::from).collect();
        if let Some(home) = std::env::var_os("HOME") { system.extend(USER_FONT_DIRS.iter().map(|dir| Path::new(&home).join(dir))); }
        Self { windows: Path::new(winlayout::SYSTEM_ROOT).join("Fonts"), data: Path::new(winlayout::DATA_DIR).join("fonts"), system }
    }
}

fn modified(path: &Path) -> u64 {
    let Ok(time) = std::fs::metadata(path).and_then(|meta| meta.modified()) else { return FILETIME_UNIX_EPOCH; };
    let seconds = time.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    FILETIME_UNIX_EPOCH + seconds.saturating_mul(HUNDRED_NANOS_PER_SECOND)
}

/// Add the faces of one file; the count added. Bitmap faces only when allowed. # C: O(file faces)
pub(super) fn add_file(list: &mut FontList, path: &Path, allow_bitmap: bool, resource_flags: u32) -> u32 {
    let Some(bytes) = FaceBytes::map(path) else { return 0; };
    let metas = super::face_meta::parse(&bytes, allow_bitmap);
    if metas.is_empty() { return 0; }
    let units: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
    list.add(metas, Arc::new(bytes), &units, modified(path), 0, resource_flags)
}

/// A bare file name in the Windows font folder, then in the runtime's. # C: O(folder entries)
pub(super) fn system_file_paths(folders: &Folders, name: &str) -> Vec<PathBuf> {
    if name.contains(['\\', '/']) { return Vec::new(); }
    [&folders.windows, &folders.data].into_iter().filter_map(|dir| find_case_insensitive(dir, name)).collect()
}

/// A bare file name: the Windows font folder's copy, else the runtime's. # C: O(file faces)
pub(super) fn add_system_file(list: &mut FontList, folders: &Folders, name: &str, allow_bitmap: bool) -> u32 {
    for path in system_file_paths(folders, name) {
        let added = add_file(list, &path, allow_bitmap, 0);
        if added != 0 { return added; }
    }
    0
}

fn find_case_insensitive(dir: &Path, name: &str) -> Option<PathBuf> {
    let exact = dir.join(name);
    if exact.is_file() { return Some(exact); }
    std::fs::read_dir(dir).ok()?.flatten().map(|entry| entry.path())
        .find(|path| path.file_name().is_some_and(|file| file.to_string_lossy().eq_ignore_ascii_case(name)))
}

fn add_directory(list: &mut FontList, dir: &Path, depth: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else { return; };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() { if depth < MAX_DIRECTORY_DEPTH { add_directory(list, &path, depth + 1); } }
        else { add_file(list, &path, false, 0); }
    }
}

/// Build the whole list for code pages `ansi`/`oem` at `dpi`. # C: O(font files)
pub(super) fn build<R: FontRegistry>(registry: &mut R, folders: &Folders, ansi: u32, oem: u32, dpi: u32) -> FontList {
    let mut list = FontList::new();
    super::nls_fonts::update(registry, ansi, oem, dpi);
    for value in SYSTEM_BITMAP_VALUES {
        if let Some(name) = registry.string(HARDWARE_FONTS, value) { add_system_file(&mut list, folders, &name, true); }
    }
    add_directory(&mut list, &folders.windows, MAX_DIRECTORY_DEPTH);
    add_directory(&mut list, &folders.data, MAX_DIRECTORY_DEPTH);
    for dir in &folders.system { add_directory(&mut list, dir, 0); }
    registry_fonts(&mut list, registry, folders);
    list.reorder([&DEFAULT_SANS, &DEFAULT_FIXED, &DEFAULT_SERIF]);
    substitutes(&mut list, registry);
    replacements(&mut list, registry);
    list
}

/// Registry font entries whose face is not listed: a full path, or a
/// bitmap file name in the font folders. # C: O(values * faces)
fn registry_fonts<R: FontRegistry>(list: &mut FontList, registry: &mut R, folders: &Folders) {
    for (name, kind, data) in registry.values(WINNT_FONTS) {
        if kind != REG_SZ { continue; }
        let mut name = String::from_utf16_lossy(&name);
        if name.len() > TRUETYPE_SUFFIX.len() && name.to_ascii_lowercase().ends_with(&TRUETYPE_SUFFIX.to_ascii_lowercase()) {
            name.truncate(name.len() - TRUETYPE_SUFFIX.len());
        }
        let wanted: Vec<u16> = name.encode_utf16().collect();
        if list.faces().iter().any(|face| face.meta.scalable && super::font_list::name_eq(&face.full_name(), &wanted)) { continue; }
        let file = utf16_string(&data);
        if let Some(path) = file.strip_prefix(r"\??\").or(Some(file.as_str())).filter(|f| f.starts_with('/')) {
            add_file(list, Path::new(path), true, 0);
        } else if file.to_ascii_lowercase().ends_with(".fon") {
            add_system_file(list, folders, &file, true);
        }
    }
}

/// `name[,charset]` of one substitute side. # C: O(name)
fn split_charset(text: &str) -> (Vec<u16>, i32) {
    match text.rsplit_once(',') {
        Some((name, charset)) if !charset.is_empty() => (name.encode_utf16().collect(), charset.trim().parse().unwrap_or(0)),
        _ => (text.encode_utf16().collect(), -1),
    }
}

/// `FontSubstitutes`: a mapping between different charsets, or to the
/// default charset, is not admitted. # C: O(values)
fn substitutes<R: FontRegistry>(list: &mut FontList, registry: &mut R) {
    for (name, kind, data) in registry.values(SUBSTITUTES) {
        if kind != REG_SZ { continue; }
        let (from, from_charset) = split_charset(&String::from_utf16_lossy(&name));
        let (to, to_charset) = split_charset(&utf16_string(&data));
        if (from_charset == 0 || to_charset == from_charset) && to_charset != DEFAULT_CHARSET {
            list.add_subst(Subst { from, from_charset, to, to_charset });
        }
    }
}

/// Family replacements for families the list lacks: the first listed
/// family a value names. # C: O(values * faces)
fn replacements<R: FontRegistry>(list: &mut FontList, registry: &mut R) {
    for (name, kind, data) in registry.values(REPLACEMENTS) {
        if !list.family_faces(&name).is_empty() { continue; }
        let units: Vec<u16> = data.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
        let targets: Vec<&[u16]> = match kind {
            REG_SZ => vec![units.split(|u| *u == 0).next().unwrap_or_default()],
            REG_MULTI_SZ => units.split(|u| *u == 0).filter(|name| !name.is_empty()).collect(),
            _ => continue,
        };
        if let Some(to) = targets.into_iter().find(|to| !list.family_faces(to).is_empty()) { list.replacements.push((name, to.to_vec())); }
    }
}

#[cfg(test)]
#[path = "font_init_tests.rs"]
mod tests;

/// A registry held in memory: the hosted stand-in, and the registry of a
/// process with no registry door.
#[cfg(any(test, not(target_arch = "x86_64")))]
#[derive(Default)]
pub(super) struct MemoryRegistry { keys: std::collections::BTreeMap<String, Vec<(String, u32, Vec<u8>)>> }

#[cfg(any(test, not(target_arch = "x86_64")))]
impl FontRegistry for MemoryRegistry {
    fn values(&mut self, key: &str) -> Vec<(Vec<u16>, u32, Vec<u8>)> {
        self.keys.get(&key.to_ascii_lowercase()).map(|values| values.iter()
            .map(|(name, kind, data)| (name.encode_utf16().collect(), *kind, data.clone())).collect()).unwrap_or_default()
    }
    fn value(&mut self, key: &str, name: &str) -> Option<(u32, Vec<u8>)> {
        let values = self.keys.get(&key.to_ascii_lowercase())?;
        values.iter().find(|(n, _, _)| n.eq_ignore_ascii_case(name)).map(|(_, kind, data)| (*kind, data.clone()))
    }
    fn set(&mut self, key: &str, name: &str, kind: u32, data: &[u8]) {
        let values = self.keys.entry(key.to_ascii_lowercase()).or_default();
        match values.iter_mut().find(|(n, _, _)| n.eq_ignore_ascii_case(name)) {
            Some(slot) => { slot.1 = kind; slot.2 = data.to_vec(); }
            None => values.push((name.to_string(), kind, data.to_vec())),
        }
    }
    fn delete(&mut self, key: &str, name: &str) {
        if let Some(values) = self.keys.get_mut(&key.to_ascii_lowercase()) { values.retain(|(n, _, _)| !n.eq_ignore_ascii_case(name)); }
    }
}
