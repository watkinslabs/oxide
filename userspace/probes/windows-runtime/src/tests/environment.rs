use super::*;
use std::collections::BTreeMap;

fn host(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    pairs.iter().map(|(name, value)| (OsString::from(name), OsString::from(value))).collect()
}

fn string(kind: ValueType, text: &str) -> Value {
    let mut data: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend([0, 0]);
    Value { kind, data }
}

#[derive(Default)]
struct Fake { keys: BTreeMap<(u8, String), Vec<(String, Value)>> }

impl Fake {
    fn with(mut self, root: Root, key: &str, values: &[(&str, ValueType, &str)]) -> Self {
        let tag = match root { Root::LocalMachine => 0, Root::CurrentUser => 1, Root::Classes => 2, Root::Users => 3 };
        self.keys.insert((tag, key.to_owned()), values.iter().map(|(name, kind, text)| ((*name).to_owned(), string(*kind, text))).collect());
        self
    }
}

impl RegistrySource for Fake {
    fn values(&mut self, root: Root, key: &str) -> Option<Vec<(String, Value)>> {
        let tag = match root { Root::LocalMachine => 0, Root::CurrentUser => 1, Root::Classes => 2, Root::Users => 3 };
        self.keys.get(&(tag, key.to_owned())).cloned()
    }
}

#[test]
fn host_layer_renames_special_drops_ignored_and_unwraps_wine_prefixed() {
    let env = Environment::from_host(host(&[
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
    let env = Environment::from_host(host(&[("WINE_HOST_PATH", "/opt"), ("PATH", "/usr/bin")]));
    assert_eq!(env.get("WINE_HOST_PATH"), Some("/opt"));
    assert_eq!(env.entries().len(), 1);
}

#[test]
fn dynamic_layer_publishes_the_account_name_and_system_root() {
    let mut env = Environment::from_host(host(&[("systemroot", "D:\\old")]));
    env.add_dynamic("alice", &LoaderPaths::default());
    assert_eq!(env.get("WINEUSERNAME"), Some("alice"));
    assert_eq!(env.get("SystemDrive"), Some("C:"));
    assert_eq!(env.get("SYSTEMROOT"), Some("C:\\windows"));
    assert_eq!(env.entries().iter().filter(|(name, _)| name.eq_ignore_ascii_case("SystemRoot")).count(), 1);
}

#[test]
fn account_name_strips_path_components_and_has_a_fallback_order() {
    assert_eq!(account_name(Some("bob")), "bob");
    assert_eq!(account_name(Some("dom\\carol")), "carol");
    assert_eq!(account_name(Some("/x/dave")), "dave");
    assert!(!account_name(None).is_empty());
}

#[test]
fn registry_layer_expands_against_earlier_entries_and_appends_path() {
    let mut env = Environment::default();
    env.add_dynamic("alice", &LoaderPaths::default());
    let mut registry = Fake::default()
        .with(Root::LocalMachine, MACHINE_ENV, &[
            ("PATH", ValueType::ExpandString, "%SystemRoot%\\system32;%SystemRoot%"),
            ("TEMP", ValueType::ExpandString, "%SystemRoot%\\temp"),
            ("windir", ValueType::ExpandString, "%SystemRoot%"),
            ("PROCESSOR_ARCHITECTURE", ValueType::String, "AMD64"),
            ("EMPTY", ValueType::String, ""),
            ("UNKNOWN", ValueType::ExpandString, "%NOPE%\\x"),
        ])
        .with(Root::CurrentUser, "Environment", &[("PATH", ValueType::String, "C:\\user")])
        .with(Root::CurrentUser, "Volatile Environment", &[("USERPROFILE", ValueType::String, "C:\\users\\alice")]);
    env.add_registry(&mut registry);
    assert_eq!(env.get("PATH"), Some("C:\\windows\\system32;C:\\windows;C:\\user"));
    assert_eq!(env.get("TEMP"), Some("C:\\windows\\temp"));
    assert_eq!(env.get("windir"), Some("C:\\windows"));
    assert_eq!(env.get("PROCESSOR_ARCHITECTURE"), Some("AMD64"));
    assert_eq!(env.get("EMPTY"), None);
    assert_eq!(env.get("UNKNOWN"), Some("%NOPE%\\x"));
    assert_eq!(env.get("USERPROFILE"), Some("C:\\users\\alice"));
}

#[test]
fn registry_layer_derives_profile_program_files_and_computer_name() {
    let mut env = Environment::default();
    env.add_dynamic("alice", &LoaderPaths::default());
    let mut registry = Fake::default()
        .with(Root::LocalMachine, PROFILE_LIST, &[("ProgramData", ValueType::ExpandString, "%SystemDrive%\\ProgramData"), ("Public", ValueType::String, "C:\\users\\Public")])
        .with(Root::LocalMachine, CURRENT_VERSION, &[
            ("ProgramFilesDir", ValueType::String, "C:\\Program Files"),
            ("ProgramFilesDir (x86)", ValueType::String, "C:\\Program Files (x86)"),
            ("CommonFilesDir", ValueType::String, "C:\\Program Files\\Common Files"),
        ])
        .with(Root::LocalMachine, ACTIVE_COMPUTER_NAME, &[("ComputerName", ValueType::String, "OXIDE")]);
    env.add_registry(&mut registry);
    assert_eq!(env.get("ALLUSERSPROFILE"), Some("C:\\ProgramData"));
    assert_eq!(env.get("ProgramData"), Some("C:\\ProgramData"));
    assert_eq!(env.get("PUBLIC"), Some("C:\\users\\Public"));
    assert_eq!(env.get("ProgramFiles(x86)"), Some("C:\\Program Files (x86)"));
    assert_eq!(env.get("ProgramW6432"), Some("C:\\Program Files"));
    assert_eq!(env.get("CommonProgramFiles"), Some("C:\\Program Files\\Common Files"));
    assert_eq!(env.get("CommonProgramW6432"), None);
    assert_eq!(env.get("COMPUTERNAME"), Some("OXIDE"));
}

#[test]
fn block_is_utf16_double_terminated_and_rejects_embedded_nul() {
    let mut env = Environment::default();
    env.set("A", Some("1"));
    let block = env.block().unwrap();
    let units: Vec<u16> = block.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    assert_eq!(String::from_utf16(&units).unwrap(), "A=1\0\0");
    assert_eq!(Environment::default().block().unwrap().len(), 4);
    env.set("B", Some("x\0y"));
    assert!(matches!(env.block(), Err(BuildError::InvalidEnvironment)));
}

#[test]
fn launch_variables_override_host_and_reject_malformed_names() {
    let env = LaunchEnvironment::new([("WINEPREFIX".to_owned(), "/games/pfx".to_owned())]).build(None).unwrap();
    assert_eq!(env.get("WINEPREFIX"), Some("/games/pfx"));
    assert!(env.get("WINEUSERNAME").is_some_and(|name| !name.is_empty()));
    assert!(matches!(LaunchEnvironment::new([("A=B".to_owned(), "v".to_owned())]).build(None), Err(BuildError::InvalidEnvironment)));
}

#[test]
fn dynamic_layer_publishes_loader_directories_as_drive_names() {
    let base = std::env::temp_dir().join(format!("oxide-loader-paths-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let unix = base.join("root");
    for dir in ["usr/share/oxide/windows/nls", "var/lib/oxide/windows", "usr/local/lib/oxide/windows/x86_64-unix", "home/alice", "windows"] { std::fs::create_dir_all(unix.join(dir)).unwrap(); }
    std::os::unix::fs::symlink(&unix, unix.join("windows/z")).unwrap();
    // Every account names the machine configuration directory (`31x§2`).
    let mut paths = LoaderPaths::for_launch(&unix.join("var/lib/oxide/windows"), &unix.join("usr/share/oxide/windows/nls/locale.nls"), &unix.join("usr/local/lib/oxide/windows/x86_64-unix"));
    paths.dos_root = unix.join("windows");
    paths.home_dir = Some(unix.join("home/alice"));
    let mut env = Environment::from_host(host(&[("WINEDATADIR", "stale"), ("WINEDLLDIR1", "stale")]));
    env.add_dynamic("alice", &paths);
    assert_eq!(env.get("WINEDATADIR"), Some(r"\??\Z:\usr\share\oxide\windows"));
    assert_eq!(env.get("WINEHOMEDIR"), Some(r"\??\Z:\home\alice"));
    assert_eq!(env.get("WINECONFIGDIR"), Some(r"\??\Z:\var\lib\oxide\windows"));
    // The installer's module source: the runtime directory above the Unix
    // libraries, and the list ends after it.
    assert_eq!(env.get("WINEDLLDIR0"), Some(r"\??\Z:\usr\local\lib\oxide\windows"));
    assert_eq!(env.get("WINEDLLDIR1"), None);
    // A directory no drive reaches is withdrawn, never left stale or invented.
    paths.data_dir = Some(base.clone());
    env.add_dynamic("alice", &paths);
    assert_eq!(env.get("WINEDATADIR"), None);
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn launch_environment_reads_the_registry_the_setup_wrote() {
    // Before setup the database holds only roots: no profile variables.
    let mut empty = Fake::default();
    let mut before = Environment::default();
    before.add_registry(&mut empty);
    assert_eq!(before.get("USERPROFILE"), None);
    // After setup the volatile environment it wrote is the launch's source.
    let mut written = Fake::default().with(Root::CurrentUser, "Volatile Environment", &[
        ("USERPROFILE", ValueType::String, r"C:\users\alice"), ("APPDATA", ValueType::String, r"C:\users\alice\AppData\Roaming"),
        ("LOCALAPPDATA", ValueType::String, r"C:\users\alice\AppData\Local"), ("HOMEDRIVE", ValueType::String, "C:"),
        ("HOMEPATH", ValueType::String, r"\users\alice"), ("USERNAME", ValueType::String, "alice"),
    ]);
    let mut after = Environment::default();
    after.add_registry(&mut written);
    assert_eq!(after.get("USERPROFILE"), Some(r"C:\users\alice"));
    assert_eq!(after.get("HOMEPATH"), Some(r"\users\alice"));
    assert_eq!(after.get("LOCALAPPDATA"), Some(r"C:\users\alice\AppData\Local"));
}

#[test]
fn unix_environment_keeps_host_names_and_applies_launch_vars() {
    let launch = LaunchEnvironment::new([("WINEPREFIX".to_owned(), "/pfx".to_owned()), ("HOME".to_owned(), "/home/l".to_owned())]);
    let unix = launch.unix_with(host(&[("XDG_RUNTIME_DIR", "/run/user/1000"), ("HOME", "/home/u"), ("PATH", "/usr/bin")])).unwrap();
    assert_eq!(unix, host(&[("XDG_RUNTIME_DIR", "/run/user/1000"), ("PATH", "/usr/bin"), ("WINEPREFIX", "/pfx"), ("HOME", "/home/l")]));
    // The Windows block is the translation of exactly this environment.
    let windows = Environment::from_host(unix.clone());
    assert_eq!(windows.get("WINE_HOST_XDG_RUNTIME_DIR"), Some("/run/user/1000"));
    assert_eq!(windows.get("XDG_RUNTIME_DIR"), None);
    let block = LaunchEnvironment::unix_block(&unix).unwrap();
    assert_eq!(&*block, &b"XDG_RUNTIME_DIR=/run/user/1000\0PATH=/usr/bin\0WINEPREFIX=/pfx\0HOME=/home/l\0"[..]);
}

#[test]
fn unix_block_refuses_a_nul_in_a_value() {
    assert!(LaunchEnvironment::unix_block(&[(OsString::from("A"), OsString::from_vec(b"x\0y".to_vec()))]).is_err());
}
