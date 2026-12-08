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
