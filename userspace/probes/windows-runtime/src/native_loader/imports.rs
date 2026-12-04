//! Load-time import gate: before the dynamic loader opens a Unix library,
//! every `ntdll.so` name it imports, and that its Wine-runtime dependencies
//! import, must have a server in this process (`native_ntdll::imports`). A
//! library that would reach a name only the Wine server can answer is
//! refused with `STATUS_PROCEDURE_NOT_FOUND`, naming each such import.
use std::collections::BTreeSet;
use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::native_ntdll::imports;

/// The status a Windows loader answers for an import it cannot bind.
pub const STATUS_PROCEDURE_NOT_FOUND: u64 = 0xc000_007a;
const NTDLL: &str = "ntdll.so";
/// Bound on the Wine-runtime dependency closure one check walks.
const MAX_OBJECTS: usize = 64;

#[cfg(target_arch = "x86_64")]
const MACHINE: u16 = elf::EM_X86_64;
#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = elf::EM_AARCH64;

/// One refused import: the object importing it and the name.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Unserved { pub object: String, pub name: String }

/// `ntdll.so`'s defined dynamic names, read once from the copy beside the
/// first checked library. # C: O(symbols) once
fn ntdll_names(dir: &Path) -> Option<&'static BTreeSet<String>> {
    static NAMES: OnceLock<Option<BTreeSet<String>>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let bytes = std::fs::read(dir.join(NTDLL)).ok()?;
        let object = elf::parse_shared_object(&bytes, MACHINE).ok()?;
        let symbols = elf::collect_dynamic_symbols(&bytes, &object).ok()?;
        Some(symbols.iter().map(|symbol| String::from_utf8_lossy(symbol.name).into_owned()).collect())
    }).as_ref()
}

/// The unserved imports of the library at `path` and of each dependency it
/// needs from its own directory (other Wine Unix libraries); `ntdll.so`
/// itself and system libraries are not walked. `Err` when an object cannot
/// be read. # C: O(objects × imports)
pub fn check_closure(path: &Path, ntdll_defines: &dyn Fn(&str) -> bool) -> Result<Vec<Unserved>, String> {
    let dir = path.parent().ok_or_else(|| format!("{} has no directory", path.display()))?;
    let mut pending: Vec<PathBuf> = vec![path.to_path_buf()];
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    while let Some(object_path) = pending.pop() {
        if !seen.insert(object_path.clone()) { continue; }
        if seen.len() > MAX_OBJECTS { return Err(format!("{}: dependency closure too large", path.display())); }
        let bytes = std::fs::read(&object_path).map_err(|error| format!("{}: {error}", object_path.display()))?;
        let object = elf::parse_shared_object(&bytes, MACHINE).map_err(|_| format!("{}: not a shared object", object_path.display()))?;
        let names = elf::collect_undefined_symbols(&bytes, &object).map_err(|_| format!("{}: unreadable imports", object_path.display()))?;
        let names: Vec<String> = names.iter().map(|symbol| String::from_utf8_lossy(symbol.name).into_owned()).collect();
        let label = object_path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        for name in imports::unserved(names.iter().map(String::as_str), ntdll_defines) {
            found.push(Unserved { object: label.clone(), name: name.to_string() });
        }
        for needed in elf::needed_names(&bytes, &object).map_err(|_| format!("{}: unreadable needs", object_path.display()))? {
            let needed = OsStr::from_bytes(needed);
            if needed == NTDLL || needed.as_bytes().contains(&b'/') { continue; }
            let candidate = dir.join(needed);
            if candidate.is_file() { pending.push(candidate); }
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// Gate one load: `Ok` when every import has a server; otherwise report the
/// unserved names on stderr and answer `STATUS_PROCEDURE_NOT_FOUND`.
/// # C: O(objects × imports)
pub fn check(path: &CStr) -> Result<(), u64> {
    let path = Path::new(OsStr::from_bytes(path.to_bytes()));
    // An absent object binds nothing; opening it answers DLL_NOT_FOUND.
    if !path.is_file() { return Ok(()); }
    let Some(dir) = path.parent() else { return Err(STATUS_PROCEDURE_NOT_FOUND); };
    let Some(defined) = ntdll_names(dir) else {
        eprintln!("windows-runtime: refusing {}: {NTDLL} beside it is unreadable", path.display());
        return Err(STATUS_PROCEDURE_NOT_FOUND);
    };
    match check_closure(path, &|name| defined.contains(name)) {
        Ok(found) if found.is_empty() => Ok(()),
        Ok(found) => {
            for entry in &found {
                eprintln!("windows-runtime: refusing {}: {} imports {} from {NTDLL}, which this process does not serve",
                    path.display(), entry.object, entry.name);
            }
            Err(STATUS_PROCEDURE_NOT_FOUND)
        }
        Err(message) => { eprintln!("windows-runtime: refusing {}: {message}", path.display()); Err(STATUS_PROCEDURE_NOT_FOUND) }
    }
}
