//! Typed registry records; mutable fields remain crate-owned.
use super::*;
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Root { LocalMachine, CurrentUser, Classes }

pub const HKEY_LOCAL_MACHINE: u64 = 0x8000_0000;
pub const HKEY_CURRENT_USER: u64 = 0x8000_0001;
pub const HKEY_CLASSES_ROOT: u64 = 0x8000_0002;

impl Root {
    /// Key a predefined root names. The classes root is the machine hive's
    /// `Software\Classes`, not a merge with the user's classes (`31ac§3`).
    pub(crate) fn path(self) -> &'static str {
        match self { Self::LocalMachine => "HKLM", Self::CurrentUser => "HKCU", Self::Classes => r"HKLM\Software\Classes" }
    }
}

/// Which roots one database serves (`31ac§3`): the system service holds the
/// machine hive (HKLM, HKCR); each account service holds only its HKCU.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Hive { Machine, Account }

impl Hive {
    /// # C: O(1)
    pub fn serves(self, root: Root) -> bool {
        match self { Self::Machine => root != Root::CurrentUser, Self::Account => root == Root::CurrentUser }
    }
}


#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ValueType { None = 0, String = 1, ExpandString = 2, Binary = 3, Dword = 4, MultiString = 7, Qword = 11 }

impl ValueType {
    pub(crate) fn decode(raw: u32) -> Option<Self> {
        Some(match raw { 0 => Self::None, 1 => Self::String, 2 => Self::ExpandString, 3 => Self::Binary, 4 => Self::Dword, 7 => Self::MultiString, 11 => Self::Qword, _ => return None })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Value { pub kind: ValueType, pub data: Vec<u8> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyInfo { pub name: String, pub subkeys: u32, pub max_subkey: u32, pub values: u32, pub max_value_name: u32, pub max_value_data: u32 }

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct KeyHandle(pub(crate) u64);

impl KeyHandle {
    pub const fn raw(self) -> u64 { self.0 }
}

/// One key: display path, values, volatility and its security descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Key { pub path: String, pub(crate) values: BTreeMap<String, (String, Value)>, pub(crate) volatile: bool, pub(crate) security: ntsec::Descriptor }

/// One open handle: the canonical key it names and the rights granted when
/// it was opened, which every later operation through it is checked against.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Opened { pub(crate) path: String, pub(crate) granted: u32 }

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error { InvalidPath, MissingKey, MissingValue, InvalidFile, Io(String), Deleted, AlreadyServing, AccessDenied, ChildMustBeVolatile, PrivilegeNotHeld, InvalidSecurity, InvalidOwner }

impl From<io::Error> for Error { fn from(error: io::Error) -> Self { Self::Io(error.to_string()) } }

/// Canonical userspace registry database. Key identity is case-insensitive;
/// display spelling is retained for enumeration and persistence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registry { pub(crate) hive: Option<Hive>, pub(crate) keys: BTreeMap<String, Key>, pub(crate) handles: BTreeMap<KeyHandle, Opened>, pub(crate) deleted: BTreeSet<KeyHandle>, pub(crate) next_handle: u64 }

/// One runtime/user registry session backed by one Linux file.
pub struct RegistryStore { pub(crate) registry: Registry, pub(crate) path: PathBuf, pub(crate) _lock: File, pub(crate) dirty: bool, pub(crate) subscriptions: BTreeMap<u64, Subscription>, pub(crate) next_subscription: u64 }

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Subscription { pub(crate) key: KeyHandle, pub(crate) filter: u64, pub(crate) subtree: bool, pub(crate) pending: bool }

#[derive(Debug)]
pub enum Request {
    /// `access` is the caller's desired access; `security` an optional
    /// self-relative descriptor for a key the create makes.
    Open { root: Root, subkey: String, access: u32 },
    Create { root: Root, subkey: String, options: u32, access: u32, security: Option<Vec<u8>> },
    OpenRelative { key: KeyHandle, subkey: String, access: u32 },
    CreateRelative { key: KeyHandle, subkey: String, options: u32, access: u32, security: Option<Vec<u8>> },
    Rename { key: KeyHandle, name: String },
    Set { key: KeyHandle, name: String, value: Value },
    DeleteValue { key: KeyHandle, name: String },
    DeleteKey { key: KeyHandle },
    Query { key: KeyHandle, name: String },
    EnumKeys { key: KeyHandle },
    EnumValues { key: KeyHandle },
    QueryKey { key: KeyHandle },
    Close { key: KeyHandle },
    Flush { key: KeyHandle },
    SaveHive { key: KeyHandle },
    LoadHive { root: Root, subkey: String, bytes: Vec<u8> },
    LoadHiveRelative { key: KeyHandle, subkey: String, bytes: Vec<u8> },
    QueryPath { key: KeyHandle },
    Subscribe { key: KeyHandle, filter: u64, subtree: bool },
    PollSubscription { subscription: u64 },
    Unsubscribe { subscription: u64 },
    /// Self-relative descriptor parts `info` names.
    QuerySecurity { key: KeyHandle, info: u32 },
    SetSecurity { key: KeyHandle, info: u32, descriptor: Vec<u8> },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Response { Handle { handle: KeyHandle, granted: u32 }, Created { handle: KeyHandle, created: bool, granted: u32 }, Value(Value), Keys(Vec<String>), Values(Vec<(String, Value)>), KeyInfo(KeyInfo), Bytes(Vec<u8>), Text(String), Subscription(u64), Notification, Success, Failure(Error) }
