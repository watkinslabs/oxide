//! Launch-time import closure: contract names resolve through the catalog's
//! API-set namespace (the schema module the kernel publishes as the process
//! `PEB.ApiSetMap`), so the launcher admits exactly the graph the process
//! loader will bind.

use std::collections::HashMap;
use std::path::PathBuf;

use pe::apiset::Namespace;

use super::{BuildError, ModuleBuffer};

/// File name of the schema module the namespace is read from.
pub(crate) const SCHEMA_MODULE: &[u8] = pe::apiset::layout::SCHEMA_MODULE;

/// The module one import of `importer` loads as, lowercase: the host the
/// namespace selects for that importer, else the name as written. A contract
/// with no host is a missing module named by the contract.
/// # C: O(name + log N_contracts)
pub(crate) fn dependency_name(api_set: Option<&Namespace<'_>>, name: &[u8], importer: &[u8]) -> Result<Vec<u8>, BuildError> {
    pe::apiset::module_name(api_set, name, Some(pe::loader_name::base_name(importer)))
        .map(|resolved| resolved.to_ascii_lowercase())
        .ok_or_else(|| BuildError::MissingModule { name: name.to_vec() })
}

/// Validate the complete PE dependency graph before constructing the raw
/// kernel ABI. Every import must name a catalog member and an actual export
/// in that member, so the handoff is all-or-nothing and no broken transitive
/// import is discovered after an address space has been published.
/// # C: O(closure imports)
pub(crate) fn validate(root_name: &[u8], root: &[u8], modules: &[ModuleBuffer], api_set: Option<&Namespace<'_>>) -> Result<(), BuildError> {
    let mut images = HashMap::new();
    for module in modules { images.insert(module.name.to_ascii_lowercase(), module.image.as_ref()); }
    let invalid = |name: &[u8], error| BuildError::InvalidModule { path: PathBuf::from(String::from_utf8_lossy(name).into_owned()), error };
    let check = |module_name: &[u8], image: &[u8]| -> Result<(), BuildError> {
        let parsed = pe::parse(image).map_err(|error| invalid(module_name, error))?;
        for import in parsed.imports().map_err(|error| invalid(module_name, error))? {
            let host = dependency_name(api_set, import.name, module_name)?;
            let Some(dependency) = images.get(&host) else { return Err(BuildError::MissingModule { name: import.name.to_vec() }) };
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
    check(root_name, root)?;
    for module in modules { check(&module.name, &module.image)?; }
    Ok(())
}

#[cfg(test)]
#[path = "tests/import_closure.rs"]
mod tests;
