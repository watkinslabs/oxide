//! Default user hive export (`31ac§3`): machine setup's account HKCU, less
//! the keys that belong to one logon or one account, becomes the hive every
//! new account database starts from.
use super::*;

/// HKCU subtrees never copied into the Default user hive: the volatile logon
/// environment the session's setup rewrites at every logon, and the expanded
/// shell-folder cache, whose values name the setup account's own profile and
/// which shell folder resolution rebuilds from `User Shell Folders`.
pub const EXCLUDED: &[&str] = &[r"HKCU\Volatile Environment", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"];

impl Registry {
    /// This account hive without the `EXCLUDED` subtrees; no handle carries
    /// over. # C: O(N_keys × EXCLUDED)
    pub fn default_user(&self) -> Registry {
        let excluded: Vec<String> = EXCLUDED.iter().map(|path| canonical(path)).collect();
        let mut out = Registry::new(Hive::Account);
        for (identity, key) in &self.keys {
            if excluded.iter().any(|root| identity == root || identity.starts_with(&format!("{root}\\"))) { continue; }
            out.keys.insert(identity.clone(), key.clone());
        }
        out
    }
}

/// Write the Default user hive from the account database at `account`,
/// atomically replacing `out`. Returns the number of keys exported.
/// # C: O(file bytes)
pub fn export_default_user(account: &Path, out: &Path) -> Result<usize, Error> {
    let (registry, _) = Registry::load(account, Hive::Account)?;
    let hive = registry.default_user();
    hive.save(out)?;
    Ok(hive.keys.values().filter(|key| !is_root(&key.path)).count())
}

#[cfg(test)]
#[path = "default_user/tests.rs"]
mod tests;
