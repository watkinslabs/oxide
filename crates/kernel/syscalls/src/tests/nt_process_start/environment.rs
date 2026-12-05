use super::environment::*;
use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec::Vec};
use syscall::registry_path::{ROOT_CURRENT_USER, ROOT_MACHINE};
use syscall::registry_wire::{REG_EXPAND_SZ, REG_SZ};

const MACHINE_ENV: &str = "System\\CurrentControlSet\\Control\\Session Manager\\Environment";
const PROFILE_LIST: &str = "Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
const CURRENT_VERSION: &str = "Software\\Microsoft\\Windows\\CurrentVersion";
const ACTIVE_COMPUTER_NAME: &str = "System\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";

fn host(pairs: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    pairs.iter().map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec())).collect()
}

fn string(kind: u32, name: &str, text: &str) -> RegistryValue {
    let mut data: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend([0, 0]);
    RegistryValue { name: name.to_owned(), kind, data }
}

#[derive(Default)]
struct Fake { keys: BTreeMap<(u8, String), Vec<(u32, &'static str, &'static str)>> }

impl Fake {
    fn with(mut self, root: u8, key: &str, values: &[(&'static str, u32, &'static str)]) -> Self {
        self.keys.insert((root, key.to_owned()), values.iter().map(|(name, kind, text)| (*kind, *name, *text)).collect());
        self
    }
}

impl RegistrySource for Fake {
    fn values(&mut self, root: u8, key: &str) -> Option<Vec<RegistryValue>> {
        self.keys.get(&(root, key.to_owned())).map(|values| values.iter().map(|(kind, name, text)| string(*kind, name, text)).collect())
    }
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
fn registry_layer_expands_against_earlier_entries_and_appends_path() {
    let mut env = Environment::default();
    env.add_dynamic("alice", &LoaderNames::default());
    let mut registry = Fake::default()
        .with(ROOT_MACHINE, MACHINE_ENV, &[
            ("PATH", REG_EXPAND_SZ, "%SystemRoot%\\system32;%SystemRoot%"),
            ("TEMP", REG_EXPAND_SZ, "%SystemRoot%\\temp"),
            ("windir", REG_EXPAND_SZ, "%SystemRoot%"),
            ("PROCESSOR_ARCHITECTURE", REG_SZ, "AMD64"),
            ("EMPTY", REG_SZ, ""),
            ("UNKNOWN", REG_EXPAND_SZ, "%NOPE%\\x"),
        ])
        .with(ROOT_CURRENT_USER, "Environment", &[("PATH", REG_SZ, "C:\\user")])
        .with(ROOT_CURRENT_USER, "Volatile Environment", &[("USERPROFILE", REG_SZ, "C:\\users\\alice")]);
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
    env.add_dynamic("alice", &LoaderNames::default());
    let mut registry = Fake::default()
        .with(ROOT_MACHINE, PROFILE_LIST, &[("ProgramData", REG_EXPAND_SZ, "%SystemDrive%\\ProgramData"), ("Public", REG_SZ, "C:\\users\\Public")])
        .with(ROOT_MACHINE, CURRENT_VERSION, &[
            ("ProgramFilesDir", REG_SZ, "C:\\Program Files"),
            ("ProgramFilesDir (x86)", REG_SZ, "C:\\Program Files (x86)"),
            ("CommonFilesDir", REG_SZ, "C:\\Program Files\\Common Files"),
        ])
        .with(ROOT_MACHINE, ACTIVE_COMPUTER_NAME, &[("ComputerName", REG_SZ, "OXIDE")]);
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
fn an_absent_registry_contributes_nothing() {
    let mut env = Environment::default();
    env.add_registry(&mut Fake::default());
    assert_eq!(env.get("USERPROFILE"), None);
    assert!(env.entries().is_empty());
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
