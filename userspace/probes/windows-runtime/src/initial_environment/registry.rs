//! The registry layer: every value of the machine `Environment`, the
//! account's profile directory as `USERPROFILE` (its profile list record, as
//! a logon environment names the token user's profile before the account
//! keys), every value of the account `Environment` and `Volatile Environment`
//! keys, then the profile, program files and computer-name variables, each
//! read after the ones before it so an expandable value sees them.

use super::Block;

/// Value types whose data the layer expands; every other type is taken as
/// UTF-16 text unchanged, as the reference takes it.
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;

/// The variable a registry value extends rather than replaces, and its separator.
const PATH: &str = "PATH";
const PATH_SEPARATOR: u16 = b';' as u16;

/// Keys the layer reads, in the order it reads them.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Key { MachineEnvironment, UserProfile, UserEnvironment, UserVolatileEnvironment, ProfileList, CurrentVersion, ComputerName }

/// The account profile record's directory value.
const PROFILE_IMAGE_PATH: &str = "ProfileImagePath";
const USERPROFILE: &str = "USERPROFILE";

/// One registry value: name and data as stored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryValue { pub name: Vec<u16>, pub kind: u32, pub data: Vec<u8> }

/// The registry as the process's own services answer it.
pub trait RegistrySource {
    type Handle;
    /// Open `key`; `None` when it cannot be opened.
    fn open(&mut self, key: Key) -> Option<Self::Handle>;
    /// The value at `index`; `None` ends the enumeration.
    fn value_at(&mut self, handle: &Self::Handle, index: u32) -> Option<RegistryValue>;
    /// The value named `name`; `None` when absent or empty.
    fn value(&mut self, handle: &Self::Handle, name: &str) -> Option<RegistryValue>;
    fn close(&mut self, handle: Self::Handle);
}

/// Apply the registry layer to `env`. # C: O(values × entries)
pub fn add_registry<S: RegistrySource>(env: &mut Block, source: &mut S) {
    add_values(env, source, Key::MachineEnvironment);
    // An account with no profile record keeps whatever the account keys name.
    if let Some(handle) = source.open(Key::UserProfile) {
        if let Some(path) = text_value(env, source, &handle, PROFILE_IMAGE_PATH) { set(env, USERPROFILE, &path); }
        source.close(handle);
    }
    for key in [Key::UserEnvironment, Key::UserVolatileEnvironment] { add_values(env, source, key); }
    if let Some(handle) = source.open(Key::ProfileList) {
        if let Some(data) = text_value(env, source, &handle, "ProgramData") { set(env, "ALLUSERSPROFILE", &data); set(env, "ProgramData", &data); }
        if let Some(data) = text_value(env, source, &handle, "PUBLIC") { set(env, "PUBLIC", &data); }
        source.close(handle);
    }
    if let Some(handle) = source.open(Key::CurrentVersion) {
        for (dir, x86, native, plain, w6432) in [
            ("ProgramFilesDir", "ProgramFilesDir (x86)", "ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"),
            ("CommonFilesDir", "CommonFilesDir (x86)", "CommonProgramFiles(x86)", "CommonProgramFiles", "CommonProgramW6432"),
        ] {
            if let Some(value) = text_value(env, source, &handle, x86) {
                set(env, native, &value);
                if let Some(value) = text_value(env, source, &handle, dir) { set(env, w6432, &value); }
            } else if let Some(value) = text_value(env, source, &handle, dir) { set(env, plain, &value); }
        }
        source.close(handle);
    }
    if let Some(handle) = source.open(Key::ComputerName) {
        if let Some(name) = text_value(env, source, &handle, "COMPUTERNAME") { set(env, "COMPUTERNAME", &name); }
        source.close(handle);
    }
}

/// Every value of `key`, in enumeration order.
fn add_values<S: RegistrySource>(env: &mut Block, source: &mut S, key: Key) {
    let Some(handle) = source.open(key) else { return };
    let mut index = 0;
    while let Some(value) = source.value_at(&handle, index) { add_variable(env, &value); index += 1; }
    source.close(handle);
}

/// One enumerated value: one trailing NUL is not data, an empty value sets
/// nothing, an expandable one expands against the entries so far, and `PATH`
/// is appended to an existing `PATH`. The value ends at its first NUL.
fn add_variable(env: &mut Block, value: &RegistryValue) {
    let mut units = units(&value.data);
    if units.last() == Some(&0) { units.pop(); }
    if units.is_empty() { return; }
    let mut data = if value.kind == REG_EXPAND_SZ { env.expand(&units) } else { units };
    truncate_at_nul(&mut data);
    if String::from_utf16_lossy(&value.name).eq_ignore_ascii_case(PATH) {
        if let Some(existing) = env.get(&value.name) {
            let mut joined = existing.to_vec();
            joined.push(PATH_SEPARATOR); joined.extend_from_slice(&data); data = joined;
        }
    }
    env.set(&value.name, Some(&data));
}

/// A named value as text: absent or zero-length data is no value; an
/// expandable value expands against the entries so far.
fn text_value<S: RegistrySource>(env: &Block, source: &mut S, handle: &S::Handle, name: &str) -> Option<Vec<u16>> {
    let value = source.value(handle, name)?;
    if value.data.is_empty() { return None; }
    let units = units(&value.data);
    let mut data = if value.kind == REG_EXPAND_SZ { env.expand(&units) } else { units };
    truncate_at_nul(&mut data);
    Some(data)
}

fn set(env: &mut Block, name: &str, value: &[u16]) { env.set(&name.encode_utf16().collect::<Vec<_>>(), Some(value)); }

fn units(data: &[u8]) -> Vec<u16> { data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect() }

fn truncate_at_nul(units: &mut Vec<u16>) { if let Some(end) = units.iter().position(|unit| *unit == 0) { units.truncate(end); } }
