use super::environment::*;
use alloc::vec::Vec;

fn host(pairs: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    pairs.iter().map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec())).collect()
}

#[test]
fn host_layer_renames_special_drops_ignored_and_unwraps_wine_prefixed() {
    let env = Environment::from_host(&host(&[
        ("PATH", "/usr/bin"), ("HOME", "/home/u"), ("XDG_RUNTIME_DIR", "/run/u"), ("QT_SCALE", "2"),
        ("VK_ICD", "x"), ("WINEPATH", "C:\\tools"), ("DISPLAY", ":0"),
    ]));
    assert_eq!(env.get("WINE_HOST_PATH"), Some("/usr/bin"));
    assert_eq!(env.get("WINE_HOST_HOME"), Some("/home/u"));
    assert_eq!(env.get("WINE_HOST_XDG_RUNTIME_DIR"), Some("/run/u"));
    assert_eq!(env.get("QT_SCALE"), None);
    assert_eq!(env.get("VK_ICD"), None);
    assert_eq!(env.get("PATH"), Some("C:\\tools"));
    assert_eq!(env.get("DISPLAY"), Some(":0"));
}

#[test]
fn host_name_with_an_explicit_host_twin_is_dropped() {
    let env = Environment::from_host(&host(&[("WINE_HOST_PATH", "/opt"), ("PATH", "/usr/bin")]));
    assert_eq!(env.get("WINE_HOST_PATH"), Some("/opt"));
    assert_eq!(env.entries().len(), 1);
}

#[test]
fn dynamic_layer_publishes_loader_names_account_and_system_root() {
    let mut env = Environment::from_host(&host(&[("systemroot", "D:\\old"), ("WINEDATADIR", "stale"), ("WINEDLLDIR1", "stale")]));
    let names = LoaderNames { data_dir: Some("\\??\\Z:\\usr\\share".into()), home_dir: None, config_dir: Some("\\??\\Z:\\var".into()), dll_dir: Some("\\??\\Z:\\lib".into()) };
    env.add_dynamic("alice", &names);
    assert_eq!(env.get("WINEUSERNAME"), Some("alice"));
    assert_eq!(env.get("SystemDrive"), Some("C:"));
    assert_eq!(env.get("SYSTEMROOT"), Some("C:\\windows"));
    assert_eq!(env.entries().iter().filter(|(name, _)| name.eq_ignore_ascii_case("SystemRoot")).count(), 1);
    assert_eq!(env.get("WINEDATADIR"), Some("\\??\\Z:\\usr\\share"));
    assert_eq!(env.get("WINEHOMEDIR"), None, "a directory no drive reaches is withdrawn");
    assert_eq!(env.get("WINEDLLDIR0"), Some("\\??\\Z:\\lib"));
    assert_eq!(env.get("WINEDLLDIR1"), None);
}

#[test]
fn account_name_prefers_user_then_logname_and_strips_path_components() {
    assert_eq!(account_name(&host(&[("USER", "bob"), ("LOGNAME", "x")])), "bob");
    assert_eq!(account_name(&host(&[("USER", ""), ("LOGNAME", "dom\\carol")])), "carol");
    assert_eq!(account_name(&host(&[("USER", "/x/dave")])), "dave");
    assert_eq!(account_name(&[]), "wine");
}

#[test]
fn the_unix_environment_is_envp_with_the_launch_variables_applied() {
    let envp: Vec<Vec<u8>> = [&b"XDG_RUNTIME_DIR=/run/user/1000"[..], b"LD_LIBRARY_PATH=/mine", b"=bad", b"noeq", b"HOME=/home/u"]
        .iter().map(|entry| entry.to_vec()).collect();
    let unix = unix_environment(&envp);
    assert_eq!(unix, host(&[("XDG_RUNTIME_DIR", "/run/user/1000"), ("HOME", "/home/u"),
        ("WINEPREFIX", winlayout::MACHINE_CONFIG_DIR), ("WINEARCH", "win64"), ("LD_LIBRARY_PATH", winlayout::UNIXLIB_DIR)]));
    // The Windows block is the translation of exactly this environment.
    let windows = Environment::from_host(&unix);
    assert_eq!(windows.get("WINE_HOST_XDG_RUNTIME_DIR"), Some("/run/user/1000"));
    assert_eq!(windows.get("XDG_RUNTIME_DIR"), None);
    assert_eq!(windows.get("WINEPREFIX"), Some(winlayout::MACHINE_CONFIG_DIR));
}
