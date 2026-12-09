//! Logon environment: values from the account's facts, shell-folder
//! expansion, and the volatile key in the account store.
use super::*;

fn logon() -> Logon {
    Logon { user: "oxide".into(), profile: r"C:\users\oxide".into(), computer: Some("OXIDE".into()), app_data: Some(r"%USERPROFILE%\AppData\Roaming".into()), local_app_data: None }
}

#[test]
fn a_logon_names_the_profile_folders_home_user_and_domain() {
    let values = volatile_values(&logon());
    let get = |name: &str| values.iter().find(|(key, _)| *key == name).map(|(_, value)| value.as_str());
    assert_eq!(get("APPDATA"), Some(r"C:\users\oxide\AppData\Roaming"));
    assert_eq!(get("LOCALAPPDATA"), Some(r"C:\users\oxide\AppData\Local"));
    assert_eq!(get("USERPROFILE"), Some(r"C:\users\oxide"));
    assert_eq!((get("HOMEDRIVE"), get("HOMEPATH")), (Some("C:"), Some(r"\users\oxide")));
    assert_eq!((get("USERNAME"), get("USERDOMAIN"), get("LOGONSERVER")), (Some("oxide"), Some("OXIDE"), Some(r"\\OXIDE")));
    assert_eq!((get("SESSIONNAME"), get("CLIENTNAME"), get("HOMESHARE")), (Some("Console"), Some("Console"), Some("")));
    // No computer name: no domain variables rather than empty ones.
    let local = volatile_values(&Logon { computer: None, ..logon() });
    assert!(local.iter().all(|(name, _)| *name != "USERDOMAIN" && *name != "LOGONSERVER"));
}

#[test]
fn a_shell_folder_expands_the_profile_variable_in_any_case() {
    assert_eq!(shell_folder(Some(r"%userprofile%\Docs"), r"C:\users\a", "x"), r"C:\users\a\Docs");
    assert_eq!(shell_folder(Some(r"D:\Data"), r"C:\users\a", "x"), r"D:\Data");
    assert_eq!(shell_folder(None, r"C:\users\a", r"AppData\Local"), r"C:\users\a\AppData\Local");
}

#[test]
fn the_logon_key_is_volatile_and_replaces_a_persistent_one() {
    let dir = std::env::temp_dir().join(format!("oxide-logon-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let db = dir.join("account.db");
    {
        let mut store = RegistryStore::open_account_exclusive(&db, &dir.join("absent.hive")).unwrap();
        // An earlier process created the key as an ordinary one, with a stale value.
        let Response::Created { handle, .. } = store.execute(Request::Create { root: Root::CurrentUser, subkey: VOLATILE_ENVIRONMENT.into(), options: 0,
            access: ntsec::access::KEY_READ | ntsec::access::KEY_WRITE, security: None, class: Name::new() }) else { panic!("create") };
        store.execute(Request::Set { key: handle, name: "STALE".into(), value: string_value("1") });
        store.execute(Request::Close { key: handle });
        store.write_logon_environment(&volatile_values(&logon())).unwrap();
        let Response::Handle { handle, .. } = store.execute(Request::Open { root: Root::CurrentUser, subkey: VOLATILE_ENVIRONMENT.into(), access: ntsec::access::KEY_READ, options: 0 }) else { panic!("open") };
        assert!(matches!(store.execute(Request::Query { key: handle, name: "STALE".into() }), Response::Failure(_)));
        let Response::Value(value) = store.execute(Request::Query { key: handle, name: "APPDATA".into() }) else { panic!("APPDATA") };
        assert_eq!(value_text(&value).as_deref(), Some(r"C:\users\oxide\AppData\Roaming"));
        store.execute(Request::Close { key: handle });
        store.flush().unwrap();
    }
    // The next logon's load finds no trace of it in the hive file.
    let mut store = RegistryStore::open_account_exclusive(&db, &dir.join("absent.hive")).unwrap();
    assert!(matches!(store.execute(Request::Open { root: Root::CurrentUser, subkey: VOLATILE_ENVIRONMENT.into(), access: ntsec::access::KEY_READ, options: 0 }), Response::Failure(_)));
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

fn typed(kind: ValueType, text: &str) -> Value { Value { kind, data: text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() } }

#[test]
fn a_user_shell_folder_resolves_as_shell_folder_resolution_caches_it() {
    let profile = r"C:\users\a";
    let resolve = |kind, text| resolved_shell_folder(&typed(kind, text), profile);
    assert_eq!(resolve(ValueType::ExpandString, r"%USERPROFILE%\AppData\Roaming").as_deref(), Some(r"C:\users\a\AppData\Roaming"));
    assert_eq!(resolve(ValueType::ExpandString, r"%userprofile%\Documents").as_deref(), Some(r"C:\users\a\Documents"));
    // Not starting with `%`, or plain REG_SZ: cached verbatim, unexpanded.
    assert_eq!(resolve(ValueType::ExpandString, r"C:\windows\Fonts").as_deref(), Some(r"C:\windows\Fonts"));
    assert_eq!(resolve(ValueType::String, r"%USERPROFILE%\Links").as_deref(), Some(r"%USERPROFILE%\Links"));
    // A variable the logon has no environment for is left to resolution.
    assert_eq!(resolve(ValueType::ExpandString, r"%SystemDrive%\Data"), None);
    assert_eq!(resolved_shell_folder(&Value { kind: ValueType::Dword, data: vec![0; 4] }, profile), None);
}

/// HKCU `Shell Folders` `AppData` as an installer reads it: the key opened
/// and the value queried with no expansion.
fn cached_app_data(store: &mut RegistryStore) -> Option<Value> {
    let Response::Handle { handle, .. } = store.execute(Request::Open { root: Root::CurrentUser, subkey: SHELL_FOLDERS.into(), access: ntsec::access::KEY_READ, options: 0 }) else { return None };
    let value = match store.execute(Request::Query { key: handle, name: "AppData".into() }) { Response::Value(value) => Some(value), _ => None };
    store.execute(Request::Close { key: handle });
    value
}

#[test]
fn a_new_account_has_its_shell_folders_cached_before_its_first_program() {
    let dir = std::env::temp_dir().join(format!("oxide-logon-cache-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (setup, hive) = (dir.join("setup-user.db"), dir.join("default-user.hive"));
    {
        // The setup account's HKCU after the installer registered its shell folders.
        let mut store = RegistryStore::open_exclusive(&setup, Hive::Account).unwrap();
        let registry = store.registry_mut();
        for (key, name, value) in [
            (USER_SHELL_FOLDERS, "AppData", typed(ValueType::ExpandString, r"%USERPROFILE%\AppData\Roaming")),
            (USER_SHELL_FOLDERS, "Local AppData", typed(ValueType::ExpandString, r"%USERPROFILE%\AppData\Local")),
            (USER_SHELL_FOLDERS, "Fonts", typed(ValueType::ExpandString, r"C:\windows\Fonts")),
            (SHELL_FOLDERS, "AppData", typed(ValueType::String, r"C:\users\root\AppData\Roaming")),
        ] {
            let key = registry.create_key(Root::CurrentUser, key).unwrap();
            registry.set_value(&key, name, value).unwrap();
        }
        store.flush().unwrap();
    }
    crate::export_default_user(&setup, r"C:\users\root", &hive).unwrap();
    let mut store = RegistryStore::open_account_exclusive(&dir.join("oxide.db"), &hive).unwrap();
    assert_eq!(cached_app_data(&mut store), None, "the Default user hive carries no setup-account cache");
    store.logon("oxide".into(), r"C:\users\oxide".into(), Some("OXIDE".into())).unwrap();
    assert_eq!(cached_app_data(&mut store), Some(typed(ValueType::String, r"C:\users\oxide\AppData\Roaming")));
    let shell = |name: &str| store.registry().query_value(&crate::registry::canonical(NameStr::new(&format!(r"HKCU\{SHELL_FOLDERS}"))), name).ok();
    assert_eq!(shell("Local AppData"), Some(typed(ValueType::String, r"C:\users\oxide\AppData\Local")));
    assert_eq!(shell("Fonts"), Some(typed(ValueType::String, r"C:\windows\Fonts")));
    // The cache persists like any account key; the next logon rewrites it in place.
    store.flush().unwrap();
    drop(store);
    let mut store = RegistryStore::open_account_exclusive(&dir.join("oxide.db"), &hive).unwrap();
    assert!(cached_app_data(&mut store).is_some());
    store.logon("oxide".into(), r"C:\users\oxide".into(), None).unwrap();
    assert_eq!(cached_app_data(&mut store), Some(typed(ValueType::String, r"C:\users\oxide\AppData\Roaming")));
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}
