//! Default user hive export contract (`31ac§3`).
use super::*;
use crate::{RegistryStore, Value, ValueType};
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT: AtomicU32 = AtomicU32::new(0);
fn dir() -> PathBuf {
    let path = std::env::temp_dir().join(format!("oxide-default-user-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&path); fs::create_dir_all(&path).unwrap(); path
}
/// Setup account's profile directory, as machine setup passes it.
const SETUP_PROFILE: &str = r"C:\users\root";
fn typed(kind: ValueType, value: &str) -> Value { Value { kind, data: value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() } }
fn text(value: &str) -> Value { typed(ValueType::ExpandString, value) }

/// Setup account HKCU as the installer leaves it: persistent defaults, the
/// unexpanded user shell folders, their expanded cache and the logon's
/// volatile environment.
fn setup_account(path: &Path) {
    let mut store = RegistryStore::open_exclusive(path, Hive::Account).unwrap();
    let registry = store.registry_mut();
    for (key, name, value) in [
        (r"Environment", "TEMP", r"%USERPROFILE%\AppData\Local\Temp"),
        (r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "Desktop", r"%USERPROFILE%\Desktop"),
        (r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", "Desktop", r"C:\users\root\Desktop"),
        (r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders\Nested", "x", "y"),
        (r"Volatile Environment", "USERPROFILE", r"C:\users\root"),
        (r"Volatile Environment Extra", "kept", "1"),
    ] {
        let key = registry.create_key(Root::CurrentUser, key).unwrap();
        registry.set_value(&key, name, text(value)).unwrap();
    }
    store.flush().unwrap();
}

#[test]
fn export_keeps_persistent_defaults_and_drops_logon_and_account_state() {
    let base = dir(); let account = base.join("setup-user.db"); let hive = base.join("default-user.hive");
    setup_account(&account);
    // Environment, Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders (six), Volatile Environment Extra.
    assert_eq!(export_default_user(&account, SETUP_PROFILE, &hive), Ok(8));
    let (exported, _) = Registry::load(&hive, Hive::Account).unwrap();
    let has = |path: &str| exported.keys.contains_key(&canonical(NameStr::new(path)));
    assert!(has(r"HKCU\Environment") && has(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"));
    assert!(!has(r"HKCU\Volatile Environment"), "the logon environment is rewritten per logon");
    assert!(!has(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"), "expanded cache names the setup account");
    assert!(!has(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders\Nested"), "a whole excluded subtree is dropped");
    assert!(has(r"HKCU\Volatile Environment Extra"), "exclusion matches whole key names, not prefixes");
    let value = exported.query_value(&canonical(NameStr::new(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")), "Desktop").unwrap();
    assert_eq!(value, text(r"%USERPROFILE%\Desktop"));
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_new_account_starts_from_the_exported_hive() {
    let base = dir(); let account = base.join("setup-user.db"); let hive = base.join("default-user.hive");
    setup_account(&account);
    export_default_user(&account, SETUP_PROFILE, &hive).unwrap();
    let store = RegistryStore::open_account_exclusive(&base.join("oxide.db"), &hive).unwrap();
    let shell = canonical(NameStr::new(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"));
    assert_eq!(store.registry().query_value(&shell, "Desktop"), Ok(text(r"%USERPROFILE%\Desktop")));
    assert!(store.registry().open_key(Root::CurrentUser, "Volatile Environment").is_err());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_missing_setup_account_exports_nothing() {
    let base = dir(); let hive = base.join("default-user.hive");
    assert!(matches!(export_default_user(&base.join("absent.db"), SETUP_PROFILE, &hive), Err(Error::Io(_))));
    assert!(!hive.exists(), "a failed export leaves no hive behind");
    fs::remove_dir_all(base).unwrap();
}

/// The setup account's shell writes its expanded temp directory into HKCU
/// `Environment` as `REG_SZ`; a new account must get its own, not the setup
/// account's (which it cannot write).
fn setup_account_with_expanded_paths(path: &Path) {
    let mut store = RegistryStore::open_exclusive(path, Hive::Account).unwrap();
    let registry = store.registry_mut();
    let env = registry.create_key(Root::CurrentUser, "Environment").unwrap();
    registry.set_value(&env, "TEMP", typed(ValueType::String, r"C:\users\root\AppData\Local\Temp")).unwrap();
    registry.set_value(&env, "TMP", typed(ValueType::ExpandString, r"c:\USERS\Root\AppData\Local\Temp")).unwrap();
    registry.set_value(&env, "HOMEISH", typed(ValueType::String, r"C:\users\root")).unwrap();
    registry.set_value(&env, "SIBLING", typed(ValueType::String, r"C:\users\rootless\x")).unwrap();
    registry.set_value(&env, "OTHER", typed(ValueType::String, r"C:\windows\temp")).unwrap();
    registry.set_value(&env, "LIST", typed(ValueType::MultiString, r"C:\users\root\x")).unwrap();
    store.flush().unwrap();
}

#[test]
fn export_generalizes_the_setup_profile_path() {
    let base = dir(); let account = base.join("setup-user.db"); let hive = base.join("default-user.hive");
    setup_account_with_expanded_paths(&account);
    export_default_user(&account, SETUP_PROFILE, &hive).unwrap();
    let store = RegistryStore::open_account_exclusive(&base.join("oxide.db"), &hive).unwrap();
    let env = canonical(NameStr::new(r"HKCU\Environment"));
    let get = |name: &str| store.registry().query_value(&env, name).unwrap();
    assert_eq!(get("TEMP"), text(r"%USERPROFILE%\AppData\Local\Temp"), "REG_SZ under the profile becomes REG_EXPAND_SZ");
    assert_eq!(get("TMP"), text(r"%USERPROFILE%\AppData\Local\Temp"), "the profile prefix matches case-insensitively");
    assert_eq!(get("HOMEISH"), text(r"%USERPROFILE%"), "the profile itself");
    assert_eq!(get("SIBLING"), typed(ValueType::String, r"C:\users\rootless\x"), "a longer name is another account");
    assert_eq!(get("OTHER"), typed(ValueType::String, r"C:\windows\temp"));
    assert_eq!(get("LIST"), typed(ValueType::MultiString, r"C:\users\root\x"), "only single strings are environment text");
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn generalize_ignores_non_strings_and_empty_profile() {
    let dword = Value { kind: ValueType::Dword, data: 1u32.to_le_bytes().to_vec() };
    assert_eq!(generalize_profile(&dword, SETUP_PROFILE), None);
    assert_eq!(generalize_profile(&typed(ValueType::String, r"C:\users\root"), ""), None);
    assert_eq!(generalize_profile(&typed(ValueType::String, r"C:\use"), SETUP_PROFILE), None, "shorter than the profile");
}
