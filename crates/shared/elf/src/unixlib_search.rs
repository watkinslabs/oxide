//! Process-owned search configuration for Wine builtin ELF modules.
//!
//! A module's Unix library is resolved on demand, by name, when the module
//! asks: the library itself from the runtime's Unix module directory, then
//! each `DT_NEEDED` name through the ordered library directories. The launch
//! records only directories; bytes are read at load time by the loader.
//!
//! Wire form (exec handoff): absolute directories separated by one NUL, module
//! directory first, library directories after it in search order.

use alloc::vec::Vec;

/// Most directories one launch may record (module directory included).
pub const MAX_UNIXLIB_DIRS: usize = 64;
/// Largest encoded directory list the exec handoff accepts.
pub const MAX_UNIXLIB_DIRS_BYTES: usize = 32 * 1024;
/// Longest single directory or object path the search builds.
pub const MAX_UNIXLIB_PATH: usize = 4096;
/// Longest Unix object name a module may request.
pub const MAX_UNIXLIB_NAME: usize = 255;
const SEPARATOR: u8 = 0;
const UNIX_SUFFIX: &[u8] = b".so";

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SearchError { Empty, NotAbsolute, TooLong, TooMany, Nul }

/// Immutable per-process search order, inherited by child NT processes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnixlibSearch { module_dir: Vec<u8>, library_dirs: Vec<Vec<u8>> }

impl UnixlibSearch {
    /// Admit one module directory and ordered library directories.
    /// # C: O(total directory bytes)
    pub fn new(module_dir: &[u8], library_dirs: &[&[u8]]) -> Result<Self, SearchError> {
        if library_dirs.len() + 1 > MAX_UNIXLIB_DIRS { return Err(SearchError::TooMany); }
        admit_dir(module_dir)?;
        let mut dirs = Vec::with_capacity(library_dirs.len());
        for dir in library_dirs { admit_dir(dir)?; dirs.push(trim(dir).to_vec()); }
        Ok(Self { module_dir: trim(module_dir).to_vec(), library_dirs: dirs })
    }

    /// Decode the exec-handoff wire form. # C: O(bytes)
    pub fn decode(bytes: &[u8]) -> Result<Self, SearchError> {
        if bytes.is_empty() { return Err(SearchError::Empty); }
        if bytes.len() > MAX_UNIXLIB_DIRS_BYTES { return Err(SearchError::TooLong); }
        let mut parts = bytes.split(|byte| *byte == SEPARATOR);
        let module = parts.next().ok_or(SearchError::Empty)?;
        let rest: Vec<&[u8]> = parts.collect();
        if rest.len() + 1 > MAX_UNIXLIB_DIRS { return Err(SearchError::TooMany); }
        Self::new(module, &rest)
    }

    /// Encode for the exec handoff. # C: O(total directory bytes)
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.module_dir.clone();
        for dir in &self.library_dirs { out.push(SEPARATOR); out.extend_from_slice(dir); }
        out
    }

    /// Runtime Unix module directory. # C: O(1)
    pub fn module_dir(&self) -> &[u8] { &self.module_dir }
    /// Ordered `DT_NEEDED` search directories. # C: O(1)
    pub fn library_dirs(&self) -> &[Vec<u8>] { &self.library_dirs }

    /// Absolute path of the Unix library named `object` in the module directory.
    /// # C: O(path)
    pub fn module_path(&self, object: &[u8]) -> Option<Vec<u8>> { join(&self.module_dir, object) }

    /// Candidate paths for one `DT_NEEDED` (or interpreter) name, in search
    /// order. A name containing `/` is a path and is not searched.
    /// # C: O(dirs * path)
    pub fn dependency_paths(&self, needed: &[u8]) -> Vec<Vec<u8>> {
        if needed.is_empty() || needed.contains(&SEPARATOR) { return Vec::new(); }
        if needed.contains(&b'/') {
            return if needed.first() == Some(&b'/') && needed.len() <= MAX_UNIXLIB_PATH { alloc::vec![needed.to_vec()] } else { Vec::new() };
        }
        self.library_dirs.iter().filter_map(|dir| join(dir, needed)).collect()
    }
}

/// Unix object name for a module's base name: ASCII only, lower-cased, the
/// last extension replaced by `.so` (appended when there is none). Any
/// directory part is dropped. `None` when no loadable name remains.
/// # C: O(name)
pub fn unix_object_name(module: &[u8]) -> Option<Vec<u8>> {
    let base = module.rsplit(|byte| *byte == b'/' || *byte == b'\\').next().unwrap_or(module);
    if base.is_empty() || base.len() > MAX_UNIXLIB_NAME || base.iter().any(|byte| *byte == 0 || *byte > 0x7f) { return None; }
    let mut name = base.to_ascii_lowercase();
    if let Some(dot) = name.iter().rposition(|byte| *byte == b'.') { name.truncate(dot); }
    if name.is_empty() { return None; }
    name.extend_from_slice(UNIX_SUFFIX);
    Some(name)
}

fn admit_dir(dir: &[u8]) -> Result<(), SearchError> {
    if dir.is_empty() { return Err(SearchError::Empty); }
    if dir.first() != Some(&b'/') { return Err(SearchError::NotAbsolute); }
    if dir.contains(&SEPARATOR) { return Err(SearchError::Nul); }
    if dir.len() > MAX_UNIXLIB_PATH { return Err(SearchError::TooLong); }
    Ok(())
}

fn trim(dir: &[u8]) -> &[u8] {
    let mut end = dir.len();
    while end > 1 && dir[end - 1] == b'/' { end -= 1; }
    &dir[..end]
}

fn join(dir: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    if name.is_empty() || name.contains(&b'/') || name.contains(&SEPARATOR) { return None; }
    let mut path = Vec::with_capacity(dir.len() + 1 + name.len());
    path.extend_from_slice(dir);
    if path.last() != Some(&b'/') { path.push(b'/'); }
    path.extend_from_slice(name);
    (path.len() <= MAX_UNIXLIB_PATH).then_some(path)
}

#[cfg(test)] #[path = "unixlib_search/tests.rs"] mod tests;
