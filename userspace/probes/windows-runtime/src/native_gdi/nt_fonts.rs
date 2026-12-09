//! The font owner's registry through this process's NT services: `HKCU`
//! names the token user's hive, and a key written is created with its
//! missing parents, as the reference creates it.
use crate::nt_registry as reg;
use super::font_init::FontRegistry;

const HKCU: &str = "HKCU\\";

pub(super) struct NtFontRegistry;

fn path(key: &str) -> Option<String> {
    match key.strip_prefix(HKCU) {
        Some(rest) => Some(format!(r"\Registry\User\{}\{rest}", crate::initial_environment::token_user_sid()?)),
        None => Some(key.to_string()),
    }
}

/// Open or create a key, creating each missing parent below the root. # C: O(depth)
fn create(key: &str) -> Option<u64> {
    let full = path(key)?;
    if let Some(handle) = reg::create(&full, reg::KEY_ALL_ACCESS) { return Some(handle); }
    let root = full.match_indices('\\').nth(2).map_or(0, |(at, _)| at);
    for (at, _) in full.match_indices('\\').filter(|(at, _)| *at > root) {
        if let Some(handle) = reg::create(&full[..at], reg::KEY_ALL_ACCESS) { reg::close(handle); }
    }
    reg::create(&full, reg::KEY_ALL_ACCESS)
}

impl FontRegistry for NtFontRegistry {
    fn values(&mut self, key: &str) -> Vec<(Vec<u16>, u32, Vec<u8>)> {
        let Some(handle) = path(key).and_then(|full| reg::open(&full, reg::KEY_READ)) else { return Vec::new(); };
        let values = (0..).map_while(|index| reg::value_at(handle, index)).collect();
        reg::close(handle);
        values
    }
    fn value(&mut self, key: &str, name: &str) -> Option<(u32, Vec<u8>)> {
        let handle = reg::open(&path(key)?, reg::KEY_READ)?;
        let value = reg::value(handle, name);
        reg::close(handle);
        value
    }
    fn set(&mut self, key: &str, name: &str, kind: u32, data: &[u8]) {
        let Some(handle) = create(key) else { trace(key, name); return; };
        if !reg::set_value(handle, name, kind, data) { trace(key, name); }
        reg::close(handle);
    }
    fn delete(&mut self, key: &str, name: &str) {
        let Some(handle) = path(key).and_then(|full| reg::open(&full, reg::KEY_ALL_ACCESS)) else { return; };
        reg::delete_value(handle, name);
        reg::close(handle);
    }
}

/// A refused write leaves the reference's registry-driven load without the
/// value; say so where the process's diagnostics go.
fn trace(key: &str, name: &str) {
    if std::env::var_os("OXIDE_GDI_TRACE").as_deref() == Some(std::ffi::OsStr::new("1")) {
        eprintln!("windows-gdi: font registry write refused {key}\\{name}");
    }
}
