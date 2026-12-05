//! Module bytes a launch submits with its root image (`31ab§1`, `31y`).
//!
//! Binding an import to a module is the process loader's decision. When the
//! admitted directory holds the runtime module, the kernel hands the process
//! to it and the runtime loader binds every import in user mode: it reads the
//! image's manifest into the process default activation context, redirects
//! each import that context names to its side-by-side assembly copy, and
//! searches the application directory before the system one. The launcher
//! therefore stages that module and the explicitly admitted components and
//! resolves nothing. Only a catalog without the runtime module, which the
//! kernel's own graph loader maps from the submitted bytes alone, is walked
//! and validated here.
//!
//! Either way the catalog carries the schema module when the directory holds
//! it: its namespace is the process `PEB.ApiSetMap` the kernel publishes and
//! the one source every contract name resolves through (`31p`§4), here and in
//! both loaders.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::{validate_size, BuildError, ModuleBuffer};

/// Module the kernel hands the process to when the catalog carries it.
pub(crate) const RUNTIME_MODULE: &[u8] = b"ntdll.dll";
/// Module whose `.apiset` section is the process API-set namespace.
pub(crate) const SCHEMA_MODULE: &[u8] = pe::apiset::layout::SCHEMA_MODULE;

/// Who binds the root image's imports. # C: O(1)
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Binder { Runtime, Kernel }

/// The binder the kernel selects for a catalog drawn from `available`.
/// # C: O(1)
pub(crate) fn binder(available: &HashMap<Vec<u8>, PathBuf>) -> Binder {
    if available.contains_key(RUNTIME_MODULE) { Binder::Runtime } else { Binder::Kernel }
}

/// Stage the catalog modules for one root image. `root_name` is the image's
/// Windows base name, used only to name the importer in a diagnostic.
/// # C: O(staged module bytes)
pub(crate) fn stage(root_name: &[u8], image: &[u8], root: &pe::Image<'_>, available: &HashMap<Vec<u8>, PathBuf>, component_paths: &[PathBuf], component_images: &[Box<[u8]>]) -> Result<Vec<ModuleBuffer>, BuildError> {
    // A catalog without the schema module gives the process no namespace:
    // no contract resolves, as with no map published.
    let schema = available.get(SCHEMA_MODULE).map(|path| -> Result<ModuleBuffer, BuildError> {
        let module = read_module(path, component_paths, component_images)?;
        pe::apiset::Namespace::from_schema_image(&module.image).map_err(|error| BuildError::InvalidModule { path: path.clone(), error })?;
        Ok(module)
    }).transpose()?;
    let mut modules = match binder(available) {
        Binder::Runtime => stage_runtime(available, component_paths, component_images)?,
        Binder::Kernel => {
            let api_set = schema.as_ref().and_then(|module| pe::apiset::Namespace::from_schema_image(&module.image).ok());
            let modules = stage_closure(root, root_name, available, component_paths, component_images, api_set.as_ref())?;
            validate_import_closure(root_name, image, &modules, api_set.as_ref())?;
            modules
        }
    };
    if let Some(schema) = schema {
        if !modules.iter().any(|module| module.name.eq_ignore_ascii_case(&schema.name)) { modules.insert(0, schema); }
    }
    if modules.len() > syscall::nt_exec::MAX_EXEC_MODULES { return Err(BuildError::CatalogTooLarge); }
    Ok(modules)
}

/// Base name of a Windows path: the component after the last separator.
/// # C: O(path)
pub(crate) fn windows_base_name(path: &[u8]) -> &[u8] {
    path.rsplit(|byte| *byte == b'\\' || *byte == b'/').next().unwrap_or(path)
}

fn stage_runtime(available: &HashMap<Vec<u8>, PathBuf>, component_paths: &[PathBuf], component_images: &[Box<[u8]>]) -> Result<Vec<ModuleBuffer>, BuildError> {
    let mut modules = Vec::with_capacity(1 + component_paths.len());
    let runtime = available.get(RUNTIME_MODULE).ok_or(BuildError::MissingModule { name: RUNTIME_MODULE.to_vec() })?;
    modules.push(read_module(runtime, component_paths, component_images)?);
    for path in component_paths {
        if path == runtime { continue; }
        modules.push(read_module(path, component_paths, component_images)?);
    }
    if modules.len() > syscall::nt_exec::MAX_EXEC_MODULES { return Err(BuildError::CatalogTooLarge); }
    Ok(modules)
}

/// Read a file through one open, close-on-exec descriptor and keep it: the
/// handoff names that descriptor as the file the bytes came from.
/// # C: O(file bytes)
pub(crate) fn read_file(path: &Path) -> std::io::Result<(Vec<u8>, fs::File)> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut blob = Vec::new();
    file.read_to_end(&mut blob)?;
    Ok((blob, file))
}

/// Read and parse one admitted module; an admitted component's snapshot wins
/// over a reread of its path. # C: O(module bytes)
fn read_module(path: &Path, component_paths: &[PathBuf], component_images: &[Box<[u8]>]) -> Result<ModuleBuffer, BuildError> {
    let (blob, file) = if let Some((_, image)) = component_paths.iter().zip(component_images).find(|(admitted, _)| admitted.as_path() == path) {
        (image.to_vec(), None)
    } else {
        let (blob, file) = read_file(path).map_err(|error| {
            eprintln!("windows-runtime: read {}: {error}", path.display()); BuildError::Io(error)
        })?;
        (blob, Some(file))
    };
    validate_size(blob.len() as u64)?;
    pe::parse(&blob).map_err(|error| BuildError::InvalidModule { path: path.to_path_buf(), error })?;
    let name = path.file_name().ok_or(BuildError::InvalidUtf8Path)?.as_bytes();
    Ok(ModuleBuffer { name: name.to_vec().into_boxed_slice(), image: blob.into_boxed_slice(), file })
}

/// Walk the root's static and delayed dependencies through `available`.
/// A delayed dependency is bound on first use, so it is queued as optional
/// and skipped when the admitted directory does not hold it; a static one
/// must exist. # C: O(closure bytes)
/// A hostless contract is a missing module when statically imported and
/// skipped when delayed. # C: O(closure bytes)
fn stage_closure(root: &pe::Image<'_>, root_name: &[u8], available: &HashMap<Vec<u8>, PathBuf>, component_paths: &[PathBuf], component_images: &[Box<[u8]>], api_set: Option<&pe::apiset::Namespace<'_>>) -> Result<Vec<ModuleBuffer>, BuildError> {
    let mut modules = Vec::new();
    let mut pending: Vec<(Vec<u8>, bool)> = Vec::new();
    for import in root.imports().map_err(BuildError::InvalidRoot)? { pending.push((dependency_name(api_set, import.name, root_name)?, true)); }
    for name in root.delay_dependencies().map_err(BuildError::InvalidRoot)? {
        if let Ok(host) = dependency_name(api_set, name, root_name) { pending.push((host, false)); }
    }
    let mut seen = HashSet::new();
    while let Some((name, required)) = pending.pop() {
        if seen.contains(&name) { continue; }
        let path = match available.get(&name) {
            Some(path) => path,
            // Not admitted: leave it unseen so a later static import of
            // the same name still reports a missing module.
            None if !required => continue,
            None => return Err(BuildError::MissingModule { name: name.clone() }),
        };
        seen.insert(name.clone());
        let module = read_module(path, component_paths, component_images)?;
        let dependency = pe::parse(&module.image).map_err(|error| BuildError::InvalidModule { path: path.clone(), error })?;
        for import in dependency.imports().map_err(|error| BuildError::InvalidModule { path: path.clone(), error })? {
            match dependency_name(api_set, import.name, &module.name) {
                Ok(host) => pending.push((host, required)),
                Err(error) if required => return Err(error),
                Err(_) => {}
            }
        }
        for name in dependency.delay_dependencies().map_err(|error| BuildError::InvalidModule { path: path.clone(), error })? {
            if let Ok(host) = dependency_name(api_set, name, &module.name) { pending.push((host, false)); }
        }
        modules.push(module);
        if modules.len() > syscall::nt_exec::MAX_EXEC_MODULES { return Err(BuildError::CatalogTooLarge); }
    }
    Ok(modules)
}

/// An import names its module file exactly; only a name without an extension
/// takes `.dll`. Modules ship as `.drv`, `.ocx`, `.cpl`, `.acm` and more, so
/// every regular file of the catalog is a candidate under its own name and an
/// import that names none of them is a missing module.
fn is_module_file(path: &Path) -> bool { path.is_file() }

/// Build the PE search index before reading any module bytes. This launcher
/// receives one primary directory plus already-selected component paths, so
/// duplicate case-insensitive names are an ambiguity rather than a precedence
/// decision. Sorting entries makes the reported pair stable despite
/// filesystem order. # C: O(directory entries)
#[cfg(test)]
pub(crate) fn stage_module_paths_from_dirs(dll_dirs: &[&Path]) -> Result<HashMap<Vec<u8>, PathBuf>, BuildError> {
    stage_module_paths_from_admitted_dirs(dll_dirs, &[])
}

pub(crate) fn stage_module_paths_from_admitted_dirs(dll_dirs: &[&Path], component_paths: &[PathBuf]) -> Result<HashMap<Vec<u8>, PathBuf>, BuildError> {
    let mut paths = Vec::new();
    for dll_dir in dll_dirs {
        let entries = fs::read_dir(dll_dir).map_err(|error| {
            eprintln!("windows-runtime: read_dir {}: {error}", dll_dir.display()); BuildError::Io(error)
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                eprintln!("windows-runtime: directory entry {}: {error}", dll_dir.display()); BuildError::Io(error)
            })?;
            let path = entry.path();
            if is_module_file(&path) { paths.push(path); }
        }
    }
    paths.extend(component_paths.iter().cloned());
    paths.sort_by(|left, right| {
        left.file_name().map(OsStr::as_bytes).cmp(&right.file_name().map(OsStr::as_bytes))
    });
    let mut available = HashMap::new();
    for path in paths {
        let name = path.file_name().ok_or(BuildError::InvalidUtf8Path)?.as_bytes();
        let key = name.to_ascii_lowercase();
        if let Some(first) = available.insert(key.clone(), path.clone()) {
            return Err(BuildError::AmbiguousModule { name: key, first, second: path });
        }
    }
    Ok(available)
}

/// The module one import of `importer` loads as, lowercase: the host the
/// namespace selects for that importer, else the name as written. A contract
/// with no host is a missing module named by the contract.
/// # C: O(name + log N_contracts)
pub(crate) fn dependency_name(api_set: Option<&pe::apiset::Namespace<'_>>, name: &[u8], importer: &[u8]) -> Result<Vec<u8>, BuildError> {
    pe::apiset::module_name(api_set, name, Some(pe::loader_name::base_name(importer)))
        .map(|resolved| resolved.to_ascii_lowercase())
        .ok_or_else(|| BuildError::MissingModule { name: name.to_vec() })
}

/// Validate a kernel-bound graph before constructing the raw ABI: every
/// import must name a catalog member and an actual export in that member, so
/// the handoff is all-or-nothing. `root_name` names the root importer.
/// # C: O(closure imports)
pub(crate) fn validate_import_closure(root_name: &[u8], root: &[u8], modules: &[ModuleBuffer], api_set: Option<&pe::apiset::Namespace<'_>>) -> Result<(), BuildError> {
    let mut images = HashMap::new();
    for module in modules {
        images.insert(module.name.to_ascii_lowercase(), module.image.as_ref());
    }
    let invalid = |name: &[u8], error| BuildError::InvalidModule { path: PathBuf::from(String::from_utf8_lossy(name).into_owned()), error };
    let validate = |module_name: &[u8], image: &[u8]| -> Result<(), BuildError> {
        let parsed = pe::parse(image).map_err(|error| invalid(module_name, error))?;
        for import in parsed.imports().map_err(|error| invalid(module_name, error))? {
            let host = dependency_name(api_set, import.name, module_name)?;
            let Some(dependency) = images.get(&host) else {
                return Err(BuildError::MissingModule { name: import.name.to_vec() });
            };
            let dependency = pe::parse(dependency).map_err(|error| invalid(&host, error))?;
            for thunk in parsed.import_thunks(&import).map_err(|error| invalid(module_name, error))? {
                if dependency.export_target(&thunk).map_err(|error| invalid(import.name, error))?.is_none() {
                    let symbol = match thunk { pe::ImportThunk::Name { name, .. } => name.to_vec(), pe::ImportThunk::Ordinal(value) => value.to_le_bytes().to_vec() };
                    return Err(BuildError::UnresolvedImport { module: module_name.to_vec(), dll: import.name.to_vec(), symbol });
                }
            }
        }
        Ok(())
    };
    validate(root_name, root)?;
    for module in modules { validate(&module.name, &module.image)?; }
    Ok(())
}

#[cfg(test)]
#[path = "tests/launch_catalog.rs"]
mod tests;
