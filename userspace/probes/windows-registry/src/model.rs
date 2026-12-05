//! Typed registry records; mutable fields remain crate-owned.
use super::*;
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Root { LocalMachine, CurrentUser, Classes, Users }

pub const HKEY_LOCAL_MACHINE: u64 = 0x8000_0000;
pub const HKEY_CURRENT_USER: u64 = 0x8000_0001;
pub const HKEY_CLASSES_ROOT: u64 = 0x8000_0002;
pub const HKEY_USERS: u64 = 0x8000_0003;

/// Whether `raw` is a predefined root handle. # C: O(1)
pub(crate) fn is_root_handle(raw: u64) -> bool { matches!(raw, HKEY_LOCAL_MACHINE | HKEY_CURRENT_USER | HKEY_CLASSES_ROOT | HKEY_USERS) }

impl Root {
    /// Root a wire or path-classification selector names. # C: O(1)
    pub fn from_code(code: u8) -> Option<Self> {
        match code { syscall::registry_path::ROOT_MACHINE => Some(Self::LocalMachine), syscall::registry_path::ROOT_CURRENT_USER => Some(Self::CurrentUser), syscall::registry_path::ROOT_CLASSES => Some(Self::Classes), syscall::registry_path::ROOT_USERS => Some(Self::Users), _ => None }
    }

    /// Every predefined root. # C: O(1)
    pub const ALL: [Self; 4] = [Self::LocalMachine, Self::CurrentUser, Self::Classes, Self::Users];

    /// Key a predefined root names. The classes root is the machine hive's
    /// `Software\Classes`, not a merge with the user's classes (`31ac§3`).
    pub(crate) fn path(self) -> &'static NameStr { NameStr::new(self.text()) }

    pub(crate) fn text(self) -> &'static str {
        match self { Self::LocalMachine => "HKLM", Self::CurrentUser => "HKCU", Self::Classes => r"HKLM\Software\Classes", Self::Users => "HKU" }
    }
}

/// Which roots one database serves (`31ac§3`): the system service holds the
/// machine hive (HKLM, HKCR) and the user hive list (HKU, with `.Default`);
/// each account service holds only its HKCU.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Hive { Machine, Account }

impl Hive {
    /// # C: O(1)
    pub fn serves(self, root: Root) -> bool {
        match self { Self::Machine => root != Root::CurrentUser, Self::Account => root == Root::CurrentUser }
    }
}


/// A value's type tag. The registry stores any tag a caller sets, named or
/// private; the named ones are associated constants.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ValueType(pub u32);

#[allow(non_upper_case_globals)]
impl ValueType {
    pub const None: Self = Self(0);
    pub const String: Self = Self(1);
    pub const ExpandString: Self = Self(2);
    pub const Binary: Self = Self(3);
    pub const Dword: Self = Self(4);
    pub const DwordBigEndian: Self = Self(5);
    pub const Link: Self = Self(6);
    pub const MultiString: Self = Self(7);
    pub const ResourceList: Self = Self(8);
    pub const FullResourceDescriptor: Self = Self(9);
    pub const ResourceRequirementsList: Self = Self(10);
    pub const Qword: Self = Self(11);
    /// Every tag is a type the registry keeps. # C: O(1)
    pub(crate) fn decode(raw: u32) -> Option<Self> { Some(Self(raw)) }
    /// The tag as stored. # C: O(1)
    pub const fn raw(self) -> u32 { self.0 }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Value { pub kind: ValueType, pub data: Vec<u8> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyInfo { pub name: Name, pub subkeys: u32, pub max_subkey: u32, pub values: u32, pub max_value_name: u32, pub max_value_data: u32,
    /// Class text the key was created with, its longest among the subkeys, and the last-write time (FILETIME units).
    pub class: Name, pub max_class: u32, pub modified: u64 }

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct KeyHandle(pub(crate) u64);

impl KeyHandle {
    pub const fn raw(self) -> u64 { self.0 }
}

/// One key: display path, values, volatility, security descriptor, class
/// text and last-write time. `id` is the key object's identity: a key
/// deleted and created again under the same path is another key. A `link`
/// key is a symbolic link: its `SymbolicLinkValue` names the key every
/// lookup through it reaches.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Key { pub path: Name, pub(crate) values: BTreeMap<Name, (Name, Value)>, pub(crate) volatile: bool, pub(crate) security: ntsec::Descriptor,
    pub(crate) id: u64, pub(crate) class: Name, pub(crate) modified: u64, pub(crate) link: bool }

/// One open handle: the canonical key it names and the rights granted when
/// it was opened, which every later operation through it is checked against.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Opened { pub(crate) path: Name, pub(crate) granted: u32, pub(crate) key: u64 }

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error { InvalidPath, MissingKey, MissingValue, InvalidFile, Io(String), Deleted, AlreadyServing, AccessDenied, ChildMustBeVolatile, PrivilegeNotHeld, InvalidSecurity, InvalidOwner, CannotDelete, NameCollision }

impl From<io::Error> for Error { fn from(error: io::Error) -> Self { Self::Io(error.to_string()) } }

/// Canonical userspace registry database. Key identity is case-insensitive;
/// display spelling is retained for enumeration and persistence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registry { pub(crate) hive: Option<Hive>, pub(crate) keys: BTreeMap<Name, Key>, pub(crate) handles: BTreeMap<KeyHandle, Opened>, pub(crate) next_handle: u64, pub(crate) next_key: u64 }

/// One runtime/user registry session backed by one Linux file.
/// `fired` holds the subscriptions a change ended since the service last
/// took them, for delivery on their connections' notification streams.
pub struct RegistryStore { pub(crate) registry: Registry, pub(crate) path: PathBuf, pub(crate) _lock: File, pub(crate) dirty: bool, pub(crate) subscriptions: BTreeMap<u64, Subscription>, pub(crate) next_subscription: u64, pub(crate) fired: Vec<u64> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Subscription { pub(crate) key: KeyHandle, pub(crate) filter: u64, pub(crate) subtree: bool }

#[derive(Clone, Debug)]
pub enum Request {
    /// `access` is the caller's desired access; `options` may carry
    /// `REG_OPTION_OPEN_LINK`.
    Open { root: Root, subkey: Name, access: u32, options: u32 },
    /// `security` is an optional self-relative descriptor and `class` the
    /// class text for the key the create makes; only the last element of
    /// `subkey` may be missing.
    Create { root: Root, subkey: Name, options: u32, access: u32, security: Option<Vec<u8>>, class: Name },
    OpenRelative { key: KeyHandle, subkey: Name, access: u32, options: u32 },
    CreateRelative { key: KeyHandle, subkey: Name, options: u32, access: u32, security: Option<Vec<u8>>, class: Name },
    Rename { key: KeyHandle, name: Name },
    Set { key: KeyHandle, name: Name, value: Value },
    DeleteValue { key: KeyHandle, name: Name },
    DeleteKey { key: KeyHandle },
    Query { key: KeyHandle, name: Name },
    EnumKeys { key: KeyHandle },
    EnumValues { key: KeyHandle },
    QueryKey { key: KeyHandle },
    Close { key: KeyHandle },
    Flush { key: KeyHandle },
    SaveHive { key: KeyHandle },
    LoadHive { root: Root, subkey: Name, bytes: Vec<u8> },
    LoadHiveRelative { key: KeyHandle, subkey: Name, bytes: Vec<u8> },
    QueryPath { key: KeyHandle },
    Subscribe { key: KeyHandle, filter: u64, subtree: bool },
    /// A token pairing a notification stream with this connection; the
    /// service, not the store, answers it.
    NotifyToken,
    /// Make this connection the notification stream `token` names; answered
    /// by the service with the token echoed on the stream, no reply frame.
    NotifyAttach { token: u64 },
    Unsubscribe { subscription: u64 },
    /// Self-relative descriptor parts `info` names.
    QuerySecurity { key: KeyHandle, info: u32 },
    SetSecurity { key: KeyHandle, info: u32, descriptor: Vec<u8> },
    /// Unload the hive loaded at `subkey` below a root or a key.
    Unload { root: Root, subkey: Name },
    UnloadRelative { key: KeyHandle, subkey: Name },
    /// Set a key's last-write time (FILETIME units).
    SetWriteTime { key: KeyHandle, time: u64 },
    /// Replace a key's values and subkeys with an exported hive's.
    Restore { key: KeyHandle, bytes: Vec<u8> },
    /// Run `request` as `subject`, the calling thread's token, which the
    /// connection's identity must be able to assert (`31ac§3`).
    As { subject: ntsec::Subject, request: Box<Request> },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Response { Handle { handle: KeyHandle, granted: u32 },
    /// The name crossed a link key: look up `target` then `rest` instead.
    Reparse { target: Name, rest: Name }, Created { handle: KeyHandle, created: bool, granted: u32 }, Value(Value), Keys(Vec<Name>), Values(Vec<(Name, Value)>), KeyInfo(KeyInfo), Bytes(Vec<u8>), Text(Name), Subscription(u64), Token(u64), Success, Failure(Error) }
