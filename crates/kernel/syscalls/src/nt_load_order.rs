//! Module load order (`31p§3`): whether an image section over a file lays
//! out the file or the runtime module of its name. Configured per module by
//! `WINEDLLOVERRIDES` in the process's Unix environment, then
//! `HKCU\Software\Wine\AppDefaults\<app>\DllOverrides`, then
//! `HKCU\Software\Wine\DllOverrides`; the explicit name first, then the
//! base name after `*`, then (outside the system folder) the bare base name.
//! An unconfigured module outside the system folder takes native first when
//! it is the process's main image, else the order its version resource's
//! vendor implies. Ungated: the registry reads stay in `nt_registry::load_order`.

use alloc::{string::String, vec::Vec};
use pe::builtin::Mark;
use pe::version_res::Company;

/// Variable naming per-module load orders.
pub const OVERRIDES_VARIABLE: &[u8] = b"WINEDLLOVERRIDES";
/// Per-account overrides key, below HKCU.
pub const STANDARD_KEY: &str = "Software\\Wine\\DllOverrides";
/// Per-application overrides keys live below this key, as `<app>\DllOverrides`.
pub const APP_DEFAULTS_KEY: &str = "Software\\Wine\\AppDefaults";
const SEPARATORS: [char; 3] = [',', ' ', '\t'];

/// One module's load order.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum LoadOrder { Disabled, Native, Builtin, NativeBuiltin, BuiltinNative, Default }

/// Parse one order value: tokens `n…` (native) and `b…` (builtin) separated
/// by `,`, space or tab, at most two counted; nothing is `Disabled`.
/// # C: O(value)
pub fn parse(order: &str) -> LoadOrder {
    let mut ret = LoadOrder::Disabled;
    for token in order.split(SEPARATORS).filter(|token| !token.is_empty()) {
        match token.as_bytes()[0] {
            b'n' | b'N' => match ret {
                LoadOrder::Disabled => ret = LoadOrder::Native,
                LoadOrder::Builtin => return LoadOrder::BuiltinNative,
                _ => {}
            },
            b'b' | b'B' => match ret {
                LoadOrder::Disabled => ret = LoadOrder::Builtin,
                LoadOrder::Native => return LoadOrder::NativeBuiltin,
                _ => {}
            },
            _ => {}
        }
    }
    ret
}

/// `WINEDLLOVERRIDES`: `;`-separated `names=order` sets, names separated by
/// `,`/space/tab with a `.dll` suffix dropped; a later setting of a name
/// replaces an earlier one. A set without `=` is ignored.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EnvOverrides { entries: Vec<(String, LoadOrder)> }

impl EnvOverrides {
    /// # C: O(value × entries)
    pub fn parse(value: &str) -> Self {
        let mut out = Self::default();
        for set in value.split(';').filter(|set| !set.is_empty()) {
            let Some((names, order)) = set.split_once('=') else { continue };
            let order = parse(order);
            for name in names.split(SEPARATORS).filter(|name| !name.is_empty()) {
                let name = strip_dll(name);
                match out.entries.iter_mut().find(|(known, _)| known.eq_ignore_ascii_case(name)) {
                    Some(entry) => entry.1 = order,
                    None => out.entries.push((String::from(name), order)),
                }
            }
        }
        out
    }

    /// # C: O(entries)
    pub fn get(&self, module: &str) -> Option<LoadOrder> {
        self.entries.iter().find(|(name, _)| name.eq_ignore_ascii_case(module)).map(|(_, order)| *order)
    }
}

/// The registry half of the lookup; each answers one value name's order.
pub trait RegistryOverrides {
    /// `AppDefaults\<app>\DllOverrides`, `None` when absent.
    fn app(&mut self, module: &str) -> Option<LoadOrder>;
    /// `DllOverrides`, `None` when absent.
    fn standard(&mut self, module: &str) -> Option<LoadOrder>;
}

/// Configured order of the module an NT path names, `None` when nothing is
/// configured. `system_dir` is whether the file is directly in the system
/// folder. # C: O(entries) plus up to six registry reads
pub fn configured(nt_path: &str, system_dir: bool, env: &EnvOverrides, registry: &mut dyn RegistryOverrides) -> Option<LoadOrder> {
    let path = nt_path.strip_prefix("\\??\\").unwrap_or(nt_path);
    let module = strip_dll(path);
    let basename = base_name(module);
    let mut value = |name: &str| env.get(name).or_else(|| registry.app(name)).or_else(|| registry.standard(name));
    let explicit = if system_dir { basename } else { module };
    if let Some(order) = value(explicit) { return Some(order); }
    let mut wildcard = String::from("*");
    wildcard.push_str(basename);
    if let Some(order) = value(&wildcard) { return Some(order); }
    if !system_dir { return value(basename); }
    None
}

/// Vendor prefixes of a version resource's `CompanyName`, compared
/// caselessly, and the order each implies; any other vendor runs native first.
const VENDORS: [(&str, LoadOrder); 2] = [("Microsoft", LoadOrder::Default), ("Twain Working Group", LoadOrder::Builtin)];

/// Order a version resource implies: none is native first, an unreadable
/// one or no company name the default, else by vendor prefix.
/// # C: O(name)
pub fn version_order(company: &Company) -> LoadOrder {
    let name = match company { Company::Absent => return LoadOrder::NativeBuiltin, Company::Unknown => return LoadOrder::Default, Company::Name(name) => name };
    let folded = |unit: u16| if unit < 0x80 { (unit as u8).to_ascii_lowercase() as u16 } else { unit };
    VENDORS.iter().find(|(vendor, _)| vendor.len() <= name.len()
        && vendor.bytes().zip(name.iter()).all(|(c, &unit)| c.to_ascii_lowercase() as u16 == folded(unit)))
        .map_or(LoadOrder::NativeBuiltin, |(_, order)| *order)
}

/// The order of a module nothing configures. A module in the system
/// folder, or a runtime-marked or placeholder file, takes the default; a
/// process's main image takes native first; any other file the order its
/// version resource implies (`company` reads it only then).
/// # C: O(1) plus `company`
pub fn unconfigured(mark: Mark, system_directory: bool, main_image: bool, company: impl FnOnce() -> Company) -> LoadOrder {
    if system_directory || !matches!(mark, Mark::Native) { return LoadOrder::Default; }
    if main_image { return LoadOrder::NativeBuiltin; }
    version_order(&company())
}

/// Base name: drive and directories removed. # C: O(path)
pub fn base_name(path: &str) -> &str {
    let path = if path.as_bytes().get(1) == Some(&b':') { &path[2..] } else { path };
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn strip_dll(name: &str) -> &str {
    match name.rfind('.') {
        Some(dot) if name[dot..].eq_ignore_ascii_case(".dll") => &name[..dot],
        _ => name,
    }
}

#[cfg(test)]
#[path = "tests/nt_load_order.rs"]
mod tests;
