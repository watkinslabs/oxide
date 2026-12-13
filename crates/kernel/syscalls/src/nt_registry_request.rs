//! Decisions of an NT key open or create, ungated so the guest's request
//! shapes are testable hosted (`31ac§3`): the `OBJECT_ATTRIBUTES` record,
//! the name's start (a hive by absolute path, or a key handle), the options
//! the service request carries, and the disposition reported.

use syscall::{registry_name::{Name, NameStr}, registry_wire};

const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
/// `OBJ_OPENLINK`: open a symbolic link itself.
pub(crate) const OBJ_OPENLINK: u32 = 0x100;
/// x64 `OBJECT_ATTRIBUTES` size.
pub(crate) const OBJECT_ATTRIBUTES_BYTES: usize = 48;

/// The fields of one `OBJECT_ATTRIBUTES` record a key request reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct KeyAttributes { pub root: u64, pub object_name: u64, pub attributes: u32 }

/// Read an `OBJECT_ATTRIBUTES` record: the x64 native ABI requires its exact
/// record size; both shorter and extended lengths are invalid. # C: O(1)
pub(crate) fn key_attributes(record: &[u8; OBJECT_ATTRIBUTES_BYTES]) -> Result<KeyAttributes, u64> {
    let word = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().unwrap_or([0; 8]));
    let length = u32::from_le_bytes(record[0..4].try_into().unwrap_or([0; 4]));
    if length as usize != OBJECT_ATTRIBUTES_BYTES { return Err(STATUS_INVALID_PARAMETER); }
    Ok(KeyAttributes { root: word(8), object_name: word(16), attributes: u32::from_le_bytes(record[24..28].try_into().unwrap_or([0; 4])) })
}

/// Where a key name starts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum KeyStart {
    /// An absolute name: the hive selector and the path within it.
    Hive { root: u8, name: Name },
    /// A name below the key handle `RootDirectory` names.
    Below { handle: u64, name: Name },
}

/// The start of `name` given `RootDirectory` `root` (0 for none), for a
/// caller whose user SID is `own_sid`. # C: O(name)
pub(crate) fn key_start(root: u64, name: &NameStr, own_sid: &str) -> Result<KeyStart, u64> {
    if root == 0 {
        let (root, name) = syscall::registry_path::classify_absolute(name, own_sid)?;
        return Ok(KeyStart::Hive { root, name });
    }
    Ok(KeyStart::Below { handle: root, name: syscall::registry_path::classify_relative(name)? })
}

/// Options an open sends: of `NtOpenKeyEx`'s options only
/// `REG_OPTION_OPEN_LINK` has an effect (the rest are ignored, as the
/// reference ignores them); `OBJ_OPENLINK` in the attributes asks the same.
/// # C: O(1)
pub(crate) const fn open_options(ex_options: u32, attributes: u32) -> u32 {
    (ex_options & registry_wire::REG_OPTION_OPEN_LINK) | if attributes & OBJ_OPENLINK != 0 { registry_wire::REG_OPTION_OPEN_LINK } else { 0 }
}

/// Options a create sends: the caller's, plus `REG_OPTION_OPEN_LINK` under
/// `OBJ_OPENLINK`. # C: O(1)
pub(crate) const fn create_options(options: u32, attributes: u32) -> u32 {
    options | if attributes & OBJ_OPENLINK != 0 { registry_wire::REG_OPTION_OPEN_LINK } else { 0 }
}

/// Bytes of a counted UTF-16 name with `length`, `_maximum` and `buffer`: whole code
/// units within `bound`, and a buffer when any are named. `MaximumLength`
/// is not read: kernelbase builds the per-element names of a key walk from
/// a sub-span of the caller's string and leaves it unset, and the
/// reference never consults it for a name. # C: O(1)
pub(crate) fn counted_name_bytes(length: u16, _maximum: u16, buffer: u64, bound: usize) -> Option<usize> {
    let length = usize::from(length);
    (length & 1 == 0 && length <= bound && !(length != 0 && buffer == 0)).then_some(length)
}

#[cfg(test)]
#[path = "tests/nt_registry_request.rs"]
mod tests;
