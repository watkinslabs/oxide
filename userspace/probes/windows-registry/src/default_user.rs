//! Default user hive export (`31ac§3`): machine setup's account HKCU, less
//! the keys that belong to one logon or one account and with the setup
//! account's profile path generalized, becomes the hive every new account
//! database starts from.
use super::*;

/// HKCU subtrees never copied into the Default user hive: the volatile logon
/// environment the session's setup rewrites at every logon, and the expanded
/// shell-folder cache, whose values name the setup account's own profile and
/// which shell folder resolution rebuilds from `User Shell Folders`.
pub const EXCLUDED: &[&str] = &[r"HKCU\Volatile Environment", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"];

/// Variable naming the logged-on account's profile directory; a generalized
/// value names the profile through it.
pub const PROFILE_VARIABLE: &str = "%USERPROFILE%";

impl Registry {
    /// This account hive without the `EXCLUDED` subtrees, every string value
    /// naming `profile` (the setup account's profile directory) generalized
    /// (`generalize_profile`); no handle carries over.
    /// # C: O(N_keys × EXCLUDED + value bytes)
    pub fn default_user(&self, profile: &str) -> Registry {
        let excluded: Vec<Name> = EXCLUDED.iter().map(|path| canonical(NameStr::new(path))).collect();
        let mut out = Registry::new(Hive::Account);
        for (identity, key) in &self.keys {
            if excluded.iter().any(|root| identity == root || below(identity, root)) { continue; }
            let mut key = key.clone();
            for (_, value) in key.values.values_mut() { if let Some(general) = generalize_profile(value, profile) { *value = general; } }
            out.keys.insert(identity.clone(), key);
        }
        out
    }
}

/// A `REG_SZ`/`REG_EXPAND_SZ` value whose text is `profile` or starts with
/// `profile\` (case-insensitive), as `REG_EXPAND_SZ` naming the profile
/// through `PROFILE_VARIABLE`, so each account expands it to its own profile
/// (a new account's `Environment` `TEMP` is `%USERPROFILE%\AppData\Local\Temp`).
/// Any other value: `None`. # C: O(value bytes)
pub fn generalize_profile(value: &Value, profile: &str) -> Option<Value> {
    if value.kind != ValueType::String && value.kind != ValueType::ExpandString { return None; }
    let units: Vec<u16> = value.data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let end = units.iter().position(|unit| *unit == 0).unwrap_or(units.len());
    let text = String::from_utf16(&units[..end]).ok()?;
    let head = text.get(..profile.len())?;
    let rest = &text[profile.len()..];
    if profile.is_empty() || !head.eq_ignore_ascii_case(profile) || !(rest.is_empty() || rest.starts_with('\\')) { return None; }
    let data = PROFILE_VARIABLE.encode_utf16().chain(rest.encode_utf16()).chain([0]).flat_map(u16::to_le_bytes).collect();
    Some(Value { kind: ValueType::ExpandString, data })
}

/// Write the Default user hive from the account database at `account`,
/// whose profile directory is `profile` (NT path), atomically replacing
/// `out`. Returns the number of keys exported. # C: O(file bytes)
pub fn export_default_user(account: &Path, profile: &str, out: &Path) -> Result<usize, Error> {
    let (registry, _) = Registry::load(account, Hive::Account)?;
    let hive = registry.default_user(profile);
    hive.save(out)?;
    Ok(hive.keys.values().filter(|key| !is_root(&key.path)).count())
}

#[cfg(test)]
#[path = "default_user/tests.rs"]
mod tests;
