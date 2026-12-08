//! The registry layer against the reference's init order: host translation,
//! loader-owned variables (the kernel's exec), then the registry (this
//! process's init).
use super::*;
use std::collections::BTreeMap;

fn w(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

fn value(name: &str, kind: u32, text: &str) -> RegistryValue {
    let mut data: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend([0, 0]);
    RegistryValue { name: w(name), kind, data }
}

/// Keys with ordered values; every open and close is recorded.
#[derive(Default)]
struct Fake { keys: BTreeMap<Key, Vec<RegistryValue>>, opened: Vec<Key>, open_now: usize }
impl Fake {
    fn with(mut self, key: Key, values: &[(&str, u32, &str)]) -> Self {
        self.keys.insert(key, values.iter().map(|(name, kind, text)| value(name, *kind, text)).collect()); self
    }
}
impl RegistrySource for Fake {
    type Handle = Key;
    fn open(&mut self, key: Key) -> Option<Key> { self.opened.push(key); self.keys.contains_key(&key).then(|| { self.open_now += 1; key }) }
    fn value_at(&mut self, key: &Key, index: u32) -> Option<RegistryValue> { self.keys[key].get(index as usize).cloned() }
    fn value(&mut self, key: &Key, name: &str) -> Option<RegistryValue> { self.keys[key].iter().find(|value| String::from_utf16_lossy(&value.name).eq_ignore_ascii_case(name)).cloned() }
    fn close(&mut self, _: Key) { self.open_now -= 1; }
}

fn get(env: &Block, name: &str) -> Option<String> { env.get(&w(name)).map(String::from_utf16_lossy) }

/// The block the exec door publishes: the host translation, then the
/// loader-owned variables, `=C:`-style entries kept as they are.
fn kernel_block() -> Block {
    let mut units = Vec::new();
    for entry in ["=C:=C:\\work", "WINE_HOST_PATH=/usr/bin", "PATH=C:\\tools", "WINEUSERNAME=alice", "SystemDrive=C:", "SystemRoot=C:\\windows"] {
        units.extend(w(entry)); units.push(0);
    }
    units.push(0);
    Block::parse(&units)
}

fn machine() -> Fake {
    Fake::default()
        .with(Key::MachineEnvironment, &[
            ("PATH", REG_EXPAND_SZ, "%SystemRoot%\\system32;%SystemRoot%"),
            ("TEMP", REG_EXPAND_SZ, "%SystemRoot%\\temp"),
            ("windir", REG_EXPAND_SZ, "%SystemRoot%"),
            ("PROCESSOR_ARCHITECTURE", REG_SZ, "AMD64"),
            ("EMPTY", REG_SZ, ""),
            ("UNKNOWN", REG_EXPAND_SZ, "%NOPE%\\x"),
        ])
        .with(Key::UserEnvironment, &[("PATH", REG_SZ, "C:\\user")])
        .with(Key::UserVolatileEnvironment, &[("USERPROFILE", REG_SZ, "C:\\users\\alice")])
        .with(Key::ProfileList, &[("ProgramData", REG_EXPAND_SZ, "%SystemDrive%\\ProgramData"), ("Public", REG_SZ, "C:\\users\\Public")])
        .with(Key::CurrentVersion, &[
            ("ProgramFilesDir", REG_SZ, "C:\\Program Files"),
            ("ProgramFilesDir (x86)", REG_SZ, "C:\\Program Files (x86)"),
            ("CommonFilesDir", REG_SZ, "C:\\Program Files\\Common Files"),
        ])
        .with(Key::ComputerName, &[("ComputerName", REG_SZ, "OXIDE")])
}

#[test]
fn the_registry_layer_follows_the_exec_doors_layers_in_reference_order() {
    let mut env = kernel_block();
    let mut registry = machine();
    add_registry(&mut env, &mut registry);
    // Expandable machine values see the loader-owned SystemRoot the exec
    // published, and PATH extends the host-translated PATH.
    assert_eq!(get(&env, "PATH").as_deref(), Some("C:\\tools;C:\\windows\\system32;C:\\windows;C:\\user"));
    assert_eq!(get(&env, "TEMP").as_deref(), Some("C:\\windows\\temp"));
    assert_eq!(get(&env, "windir").as_deref(), Some("C:\\windows"));
    assert_eq!(get(&env, "PROCESSOR_ARCHITECTURE").as_deref(), Some("AMD64"));
    assert_eq!(get(&env, "EMPTY"), None, "an empty value sets nothing");
    assert_eq!(get(&env, "UNKNOWN").as_deref(), Some("%NOPE%\\x"));
    assert_eq!(get(&env, "USERPROFILE").as_deref(), Some("C:\\users\\alice"));
    assert_eq!(get(&env, "ALLUSERSPROFILE").as_deref(), Some("C:\\ProgramData"));
    assert_eq!(get(&env, "ProgramData").as_deref(), Some("C:\\ProgramData"));
    assert_eq!(get(&env, "PUBLIC").as_deref(), Some("C:\\users\\Public"));
    assert_eq!(get(&env, "ProgramFiles(x86)").as_deref(), Some("C:\\Program Files (x86)"));
    assert_eq!(get(&env, "ProgramW6432").as_deref(), Some("C:\\Program Files"));
    assert_eq!(get(&env, "CommonProgramFiles").as_deref(), Some("C:\\Program Files\\Common Files"));
    assert_eq!(get(&env, "CommonProgramW6432"), None);
    assert_eq!(get(&env, "COMPUTERNAME").as_deref(), Some("OXIDE"));
    // The exec door's entries survive, the drive entry first and untouched.
    assert_eq!(String::from_utf16_lossy(&env.entries()[0]), "=C:=C:\\work");
    assert_eq!(get(&env, "WINEUSERNAME").as_deref(), Some("alice"));
    // Keys are read in the reference's order and every one is closed.
    assert_eq!(registry.opened, [Key::MachineEnvironment, Key::UserProfile, Key::UserEnvironment, Key::UserVolatileEnvironment, Key::ProfileList, Key::CurrentVersion, Key::ComputerName]);
    assert_eq!(registry.open_now, 0);
}

/// Positive control for the order: a layer applied before the loader-owned
/// variables exist leaves `%SystemRoot%` literal, which the test above
/// would reject.
#[test]
fn the_registry_layer_before_the_loader_variables_cannot_expand_them() {
    let mut early = Block::parse(&[0, 0]);
    add_registry(&mut early, &mut machine());
    assert_eq!(get(&early, "TEMP").as_deref(), Some("%SystemRoot%\\temp"));
    assert_ne!(get(&early, "TEMP").as_deref(), Some("C:\\windows\\temp"));
}

/// A new account: its HKCU `Environment` names the temp directory through
/// `%USERPROFILE%` and its `Volatile Environment` is empty, so the profile
/// record of the token user is what makes `TEMP` its own.
fn new_account(profile: Option<&str>) -> Fake {
    let fake = Fake::default()
        .with(Key::UserEnvironment, &[("TEMP", REG_EXPAND_SZ, "%USERPROFILE%\\AppData\\Local\\Temp"), ("TMP", REG_EXPAND_SZ, "%USERPROFILE%\\AppData\\Local\\Temp")])
        .with(Key::UserVolatileEnvironment, &[]);
    match profile { Some(path) => fake.with(Key::UserProfile, &[("ProfileImagePath", REG_EXPAND_SZ, path)]), None => fake }
}

#[test]
fn the_token_users_profile_record_names_userprofile_before_the_account_keys() {
    let mut env = kernel_block();
    let mut registry = new_account(Some("%SystemDrive%\\users\\oxide"));
    add_registry(&mut env, &mut registry);
    assert_eq!(get(&env, "USERPROFILE").as_deref(), Some("C:\\users\\oxide"));
    assert_eq!(get(&env, "TEMP").as_deref(), Some("C:\\users\\oxide\\AppData\\Local\\Temp"));
    assert_eq!(get(&env, "TMP").as_deref(), Some("C:\\users\\oxide\\AppData\\Local\\Temp"));
    assert_eq!(registry.open_now, 0);
    // A logon's volatile environment still has the last word.
    let mut env = kernel_block();
    let mut registry = new_account(Some("C:\\users\\oxide")).with(Key::UserVolatileEnvironment, &[("USERPROFILE", REG_SZ, "D:\\roam")]);
    add_registry(&mut env, &mut registry);
    assert_eq!(get(&env, "USERPROFILE").as_deref(), Some("D:\\roam"));
    assert_eq!(get(&env, "TEMP").as_deref(), Some("C:\\users\\oxide\\AppData\\Local\\Temp"));
}

/// Positive control: without the record the account's temp directory stays
/// unexpanded, which the test above rejects.
#[test]
fn without_a_profile_record_the_account_temp_cannot_expand() {
    let mut env = kernel_block();
    add_registry(&mut env, &mut new_account(None));
    assert_eq!(get(&env, "USERPROFILE"), None);
    assert_eq!(get(&env, "TEMP").as_deref(), Some("%USERPROFILE%\\AppData\\Local\\Temp"));
}

#[test]
fn an_absent_registry_leaves_the_block_unchanged() {
    let mut env = kernel_block();
    add_registry(&mut env, &mut Fake::default());
    assert_eq!(env, kernel_block());
}

#[test]
fn block_round_trips_and_edits_case_insensitively() {
    let block = kernel_block();
    assert_eq!(Block::parse(&block.encode()), block);
    assert_eq!(Block::default().encode(), [0, 0]);
    let mut env = block.clone();
    env.set(&w("systemroot"), Some(&w("D:\\win")));
    assert_eq!(env.entries().iter().filter(|entry| String::from_utf16_lossy(entry).to_ascii_lowercase().starts_with("systemroot=")).count(), 1);
    assert_eq!(String::from_utf16_lossy(env.entries().last().unwrap()), "systemroot=D:\\win");
    assert_eq!(String::from_utf16_lossy(&env.expand(&w("%SYSTEMDRIVE%\\x %unterminated"))), "C:\\x %unterminated");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_sid_is_spelled_as_the_reference_spells_it() {
    // S-1-5-18 and S-1-5-21-1-2-3-1000.
    assert_eq!(super::nt::sid_text(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).as_deref(), Some("S-1-5-18"));
    let mut sid = vec![1, 5, 0, 0, 0, 0, 0, 5];
    for sub in [21u32, 1, 2, 3, 1000] { sid.extend(sub.to_le_bytes()); }
    assert_eq!(super::nt::sid_text(&sid).as_deref(), Some("S-1-5-21-1-2-3-1000"));
}
