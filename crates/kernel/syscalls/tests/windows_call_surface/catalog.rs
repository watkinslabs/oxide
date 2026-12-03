//! Shipped Wine PE catalog: locate the x86-64 module directory the rootfs
//! stages and read one module blob by case-insensitive name.

use std::path::{Path, PathBuf};

/// The audited catalog is the one the image stages: the Wine tree this repo
/// builds (`tools/build-wine-runtime.sh`) and packages as `oxide-wine`. A host
/// Wine installation is never read — auditing a different Wine than the guest
/// runs would report a surface no boot can reach.
const CATALOG: &str = "target/artifacts/wine/x86_64/x86_64-windows";
/// The single image the Notepad campaign runs.
pub const ROOT_MODULE: &str = "notepad.exe";
/// The NT runtime module. The image stages it like every other module and the
/// kernel hands each process over to it; the synthetic export page is what the
/// kernel falls back to when no catalog carries it.
pub const RUNTIME_MODULE: &str = "ntdll.dll";
/// Modules the window manager loads by name at init rather than through an
/// import descriptor, so no import or delay descriptor names them.
pub const RUNTIME_LOADED: [(&str, &[&str]); 1] =
    [("user32.dll", &["imm32.dll", "uxtheme.dll", "comctl32.dll"])];

/// Environment key by which the gate declares that it audits a catalog. A
/// plain workspace test run does not set it and skips; the gate sets it, and
/// then an absent catalog is a failure rather than a silent pass, because a
/// green that audited nothing is indistinguishable from a green that audited
/// the surface.
pub const DECLARED: &str = "OXIDE_WINDOWS_SURFACE_GATE";

/// # C: O(1)
pub fn root() -> Option<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").join(CATALOG);
    if root.join(ROOT_MODULE).is_file() { return Some(root); }
    assert!(std::env::var_os(DECLARED).is_none(),
        "{DECLARED} declares this run audits the shipped catalog, and {} carries no {ROOT_MODULE}: \
         stage it with tools/build-wine-runtime.sh, or link a lane's target/artifacts at the tree that has it",
        root.display());
    None
}

/// # C: O(module bytes)
pub fn read(root: &Path, name: &str) -> Option<Vec<u8>> {
    let direct = root.join(name);
    if direct.is_file() { return std::fs::read(direct).ok(); }
    let path = root.join(name.to_ascii_lowercase());
    if path.is_file() { std::fs::read(path).ok() } else { None }
}

/// The catalog's API-set namespace image (its schema module's bytes), read
/// once: the same owner the launcher and kernel resolve contracts through.
/// # C: O(schema bytes) once
pub fn schema() -> Option<&'static [u8]> {
    static SCHEMA: std::sync::OnceLock<Option<Vec<u8>>> = std::sync::OnceLock::new();
    SCHEMA.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").join(CATALOG);
        read(&root, "apisetschema.dll")
    }).as_deref()
}

/// The process namespace for the audited catalog. # C: O(N_sections)
pub fn api_set() -> Option<pe::apiset::Namespace<'static>> {
    schema().and_then(|blob| pe::apiset::Namespace::from_schema_image(blob).ok())
}

/// Import descriptors carry mixed-case names and contracts; the catalog is
/// lowercase host modules. `importer` selects a host-specific value.
/// # C: O(name bytes + log N_contracts)
pub fn normalize(raw: &[u8], importer: &str) -> String {
    let resolved = pe::apiset::module_name(api_set().as_ref(), raw, Some(importer.as_bytes()))
        .unwrap_or(std::borrow::Cow::Borrowed(raw));
    String::from_utf8_lossy(&resolved).to_ascii_lowercase()
}
