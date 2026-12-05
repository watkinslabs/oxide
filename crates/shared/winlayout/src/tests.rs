use super::*;

fn socket(uid: u32) -> &'static str {
    let mut out = [0u8; 64];
    let len = account_registry_socket(uid, &mut out);
    let text = core::str::from_utf8(&out[..len]).unwrap();
    // Leak-free 'static for comparison: tests compare against literals only.
    match text {
        "/run/oxide/windows/setup/registry.sock" => "/run/oxide/windows/setup/registry.sock",
        "/run/user/1000/oxide/registry.sock" => "/run/user/1000/oxide/registry.sock",
        "/run/user/4294967295/oxide/registry.sock" => "/run/user/4294967295/oxide/registry.sock",
        "/run/user/7/oxide/registry.sock" => "/run/user/7/oxide/registry.sock",
        _ => "unexpected",
    }
}

#[test]
fn root_reaches_the_setup_account_hive_and_every_other_account_its_runtime_directory() {
    assert_eq!(socket(0), SETUP_SOCKET);
    assert_eq!(socket(1000), "/run/user/1000/oxide/registry.sock");
    assert_eq!(socket(7), "/run/user/7/oxide/registry.sock");
    assert_eq!(socket(u32::MAX), "/run/user/4294967295/oxide/registry.sock");
}

#[test]
fn the_system_folder_is_the_c_drive_system32_below_the_dos_root() {
    assert_eq!(SYSTEM32, "/windows/c/windows/system32");
    assert!(SYSTEM32.starts_with(DOS_DRIVE_C) && SYSTEM_ROOT.starts_with(DOS_DRIVE_C) && DOS_DRIVE_C.starts_with(DOS_ROOT));
    assert_eq!(SYSTEM32_DOS_PREFIX, "C:\\windows\\system32\\");
    assert!(PE_MODULE_DIR.starts_with(RUNTIME_ROOT) && UNIXLIB_DIR.starts_with(RUNTIME_ROOT) && UNIXLIB_ENTRY.starts_with(UNIXLIB_DIR));
    assert!(NLS_FILE.starts_with(DATA_DIR) && SETUP_INF.starts_with(DATA_DIR));
}
