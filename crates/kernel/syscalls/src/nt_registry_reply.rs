//! Reply records and buffer ladders for the NT registry query services.
//!
//! Every one of these services answers with a fixed header, optionally
//! followed by a name and then the value data, and reports the length the
//! caller would have needed. The header size, what counts toward the reported
//! length, and which of the two buffer statuses a short buffer earns differ
//! per service and per information class, so the whole table lives here where
//! it is testable rather than being spelled out at each call site.

use alloc::vec::Vec;

/// Longest value name any of these services accepts, in bytes.
pub const MAX_VALUE_NAME_BYTES: usize = 16383 * 2;

const STATUS_SUCCESS: u64 = 0;
const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_KEY_DELETED: u64 = 0xc000_017c;
const STATUS_PRIVILEGE_NOT_HELD: u64 = 0xc000_0061;
const STATUS_INVALID_SECURITY_DESCR: u64 = 0xc000_0079;
const STATUS_INVALID_OWNER: u64 = 0xc000_005a;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
const STATUS_CHILD_MUST_BE_VOLATILE: u64 = 0xc000_0181;
const STATUS_CANNOT_DELETE: u64 = 0xc000_0121;
const STATUS_OBJECT_NAME_COLLISION: u64 = 0xc000_0035;
/// `REG_CREATED_NEW_KEY`.
const REG_CREATED_NEW_KEY: u32 = 1;
/// `REG_OPENED_EXISTING_KEY`.
const REG_OPENED_EXISTING_KEY: u32 = 2;

/// `NtCreateKey` disposition for a create that made (`true`) or opened the key. # C: O(1)
pub fn create_disposition(created: bool) -> u32 { if created { REG_CREATED_NEW_KEY } else { REG_OPENED_EXISTING_KEY } }
/// Ends a key or value enumeration; user-mode enumerators stop only on this status.
pub const STATUS_NO_MORE_ENTRIES: u64 = 0x8000_001a;

const VALUE_BASIC_HEADER: usize = 12;
const VALUE_FULL_HEADER: usize = 20;
const VALUE_PARTIAL_HEADER: usize = 12;
const VALUE_PARTIAL_ALIGN64_HEADER: usize = 8;
const KEY_BASIC_HEADER: usize = 16;
const KEY_NODE_HEADER: usize = 24;
/// Nine 32-bit counters after the write time; the class text follows.
pub const KEY_FULL_HEADER: usize = 44;
const KEY_NAME_HEADER: usize = 4;
/// Seven 32-bit counters after the write time, padded to the record's own
/// eight-byte alignment: this class reports its whole size, not a field offset.
const KEY_CACHED_HEADER: usize = 40;
/// Absent class text is reported as this offset rather than as zero.
const NO_CLASS_OFFSET: u32 = u32::MAX;

/// Information class of a value query or enumeration.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ValueClass { Basic, Full, Partial, PartialAlign64 }

/// Information class of a key query or subkey enumeration.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum KeyClass { Basic, Node, Full, Name, Cached }

impl ValueClass {
    /// # C: O(1)
    pub fn from_raw(raw: u64) -> Option<Self> {
        // Windows reserves class 3 for the full-information Align64 form;
        // class 4 is the partial Align64 record this service serves.
        match raw { 0 => Some(Self::Basic), 1 => Some(Self::Full), 2 => Some(Self::Partial), 4 => Some(Self::PartialAlign64), _ => None }
    }
    /// # C: O(1)
    pub fn header_bytes(self) -> usize {
        match self { Self::Basic => VALUE_BASIC_HEADER, Self::Full => VALUE_FULL_HEADER, Self::Partial => VALUE_PARTIAL_HEADER, Self::PartialAlign64 => VALUE_PARTIAL_ALIGN64_HEADER }
    }
}

impl KeyClass {
    /// # C: O(1)
    pub fn from_raw(raw: u64) -> Option<Self> {
        match raw { 0 => Some(Self::Basic), 1 => Some(Self::Node), 2 => Some(Self::Full), 3 => Some(Self::Name), 4 => Some(Self::Cached), _ => None }
    }
    /// # C: O(1)
    pub fn header_bytes(self) -> usize {
        match self { Self::Basic => KEY_BASIC_HEADER, Self::Node => KEY_NODE_HEADER, Self::Full => KEY_FULL_HEADER, Self::Name => KEY_NAME_HEADER, Self::Cached => KEY_CACHED_HEADER }
    }
}

/// One complete reply record: the header the caller always gets first, and
/// the whole record whose length is what the caller must be told it needed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record { header: usize, bytes: Vec<u8> }

impl Record {
    /// Length the caller is told it needed.
    /// # C: O(1)
    pub fn result_len(&self) -> usize { self.bytes.len() }
    /// # C: O(1)
    pub fn bytes(&self) -> &[u8] { &self.bytes }
}

/// Which buffer ladder a service applies to a short reply buffer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Ladder {
    /// A buffer shorter than the header is refused as too small.
    HeaderIsMandatory,
    /// Any short buffer only overflows; value enumeration has no floor.
    OverflowOnly,
}

/// What a caller must write, and the status it must return, for one record
/// against one caller buffer length. The prefix is written whichever status
/// results: a caller that asked for less than the header still gets what fits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Delivery { pub prefix: usize, pub status: u64 }

/// Apply one service's buffer ladder to a completed record.
/// # C: O(1)
pub fn deliver(record: &Record, length: usize, ladder: Ladder) -> Delivery {
    let prefix = core::cmp::min(length, record.bytes.len());
    let status = if length < record.header && ladder == Ladder::HeaderIsMandatory { STATUS_BUFFER_TOO_SMALL }
        else if length < record.bytes.len() { STATUS_BUFFER_OVERFLOW }
        else { STATUS_SUCCESS };
    Delivery { prefix, status }
}

fn put_u32(out: &mut Vec<u8>, value: u32) { out.extend_from_slice(&value.to_le_bytes()); }
fn put_utf16(out: &mut Vec<u8>, text: &[u16]) { for unit in text { out.extend_from_slice(&unit.to_le_bytes()); } }

/// Build the reply to a value query. The name is the one the caller supplied,
/// so it is echoed back for the two classes that carry a name.
/// # C: O(name.len() + data.len())
pub fn value_query_record(class: ValueClass, name: &[u16], kind: u32, data: &[u8]) -> Record {
    let name_bytes = name.len() * 2;
    let mut bytes = Vec::new();
    match class {
        ValueClass::Basic => {
            put_u32(&mut bytes, 0); put_u32(&mut bytes, kind); put_u32(&mut bytes, name_bytes as u32);
            put_utf16(&mut bytes, name);
        }
        ValueClass::Full => {
            put_u32(&mut bytes, 0); put_u32(&mut bytes, kind);
            put_u32(&mut bytes, (VALUE_FULL_HEADER + name_bytes) as u32);
            put_u32(&mut bytes, data.len() as u32); put_u32(&mut bytes, name_bytes as u32);
            put_utf16(&mut bytes, name); bytes.extend_from_slice(data);
        }
        ValueClass::Partial => {
            put_u32(&mut bytes, 0); put_u32(&mut bytes, kind); put_u32(&mut bytes, data.len() as u32);
            bytes.extend_from_slice(data);
        }
        ValueClass::PartialAlign64 => {
            put_u32(&mut bytes, kind); put_u32(&mut bytes, data.len() as u32);
            bytes.extend_from_slice(data);
        }
    }
    Record { header: class.header_bytes(), bytes }
}

/// Build the reply to a value enumeration. The basic class reports only the
/// name it returns, never the data length, so its record stops at the name.
/// The 64-bit-aligned partial class is not an enumeration class at all.
/// # C: O(name.len() + data.len())
pub fn value_enum_record(class: ValueClass, name: &[u16], kind: u32, data: &[u8]) -> Option<Record> {
    if class == ValueClass::PartialAlign64 { return None; }
    Some(value_query_record(class, name, kind, data))
}

/// What a key query answers with besides the name: counts (absent ones
/// zero), the key's class text, the longest subkey class, and its
/// last-write time.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KeyFacts { pub subkeys: u32, pub max_subkey: u32, pub values: u32, pub max_value_name: u32, pub max_value_data: u32,
    pub class: Vec<u16>, pub max_class: u32, pub modified: u64 }

/// Build the reply to a key query or a subkey enumeration. The basic, node
/// and name classes return the name; the node and full classes return the
/// class text after it (offset `-1` when there is none); the counting
/// classes report the name length alone.
/// # C: O(name.len() + class.len())
pub fn key_record(class: KeyClass, name: &[u16], facts: &KeyFacts) -> Record {
    let name_bytes = (name.len() * 2) as u32;
    let class_bytes = (facts.class.len() * 2) as u32;
    let mut bytes = Vec::new();
    match class {
        KeyClass::Basic => {
            bytes.extend_from_slice(&facts.modified.to_le_bytes()); put_u32(&mut bytes, 0); put_u32(&mut bytes, name_bytes);
            put_utf16(&mut bytes, name);
        }
        KeyClass::Node => {
            bytes.extend_from_slice(&facts.modified.to_le_bytes()); put_u32(&mut bytes, 0);
            let offset = if class_bytes == 0 { NO_CLASS_OFFSET } else { KEY_NODE_HEADER as u32 + name_bytes };
            put_u32(&mut bytes, offset); put_u32(&mut bytes, class_bytes); put_u32(&mut bytes, name_bytes);
            put_utf16(&mut bytes, name); put_utf16(&mut bytes, &facts.class);
        }
        KeyClass::Full => {
            bytes.extend_from_slice(&facts.modified.to_le_bytes()); put_u32(&mut bytes, 0);
            let offset = if class_bytes == 0 { NO_CLASS_OFFSET } else { KEY_FULL_HEADER as u32 };
            put_u32(&mut bytes, offset); put_u32(&mut bytes, class_bytes);
            put_u32(&mut bytes, facts.subkeys); put_u32(&mut bytes, facts.max_subkey); put_u32(&mut bytes, facts.max_class);
            put_u32(&mut bytes, facts.values); put_u32(&mut bytes, facts.max_value_name); put_u32(&mut bytes, facts.max_value_data);
            put_utf16(&mut bytes, &facts.class);
        }
        KeyClass::Name => { put_u32(&mut bytes, name_bytes); put_utf16(&mut bytes, name); }
        KeyClass::Cached => {
            bytes.extend_from_slice(&facts.modified.to_le_bytes()); put_u32(&mut bytes, 0);
            put_u32(&mut bytes, facts.subkeys); put_u32(&mut bytes, facts.max_subkey);
            put_u32(&mut bytes, facts.values); put_u32(&mut bytes, facts.max_value_name);
            put_u32(&mut bytes, facts.max_value_data); put_u32(&mut bytes, name_bytes);
            bytes.extend_from_slice(&[0; KEY_CACHED_HEADER - 36]);
        }
    }
    Record { header: class.header_bytes(), bytes }
}

/// Status one registry-owner failure code earns. A reader's mutation of the
/// machine hive is `STATUS_ACCESS_DENIED` (`31ac§3`).
/// # C: O(1)
pub fn failure_status(code: u8) -> u64 {
    use syscall::registry_wire as wire;
    match code {
        wire::ERROR_INVALID_PATH | wire::ERROR_INVALID_FILE => STATUS_INVALID_PARAMETER,
        wire::ERROR_MISSING_KEY | wire::ERROR_MISSING_VALUE => STATUS_OBJECT_NAME_NOT_FOUND,
        wire::ERROR_DELETED => STATUS_KEY_DELETED,
        wire::ERROR_ACCESS_DENIED => STATUS_ACCESS_DENIED,
        wire::ERROR_CHILD_MUST_BE_VOLATILE => STATUS_CHILD_MUST_BE_VOLATILE,
        wire::ERROR_PRIVILEGE_NOT_HELD => STATUS_PRIVILEGE_NOT_HELD,
        wire::ERROR_INVALID_SECURITY => STATUS_INVALID_SECURITY_DESCR,
        wire::ERROR_INVALID_OWNER => STATUS_INVALID_OWNER,
        wire::ERROR_CANNOT_DELETE => STATUS_CANNOT_DELETE,
        wire::ERROR_NAME_COLLISION => STATUS_OBJECT_NAME_COLLISION,
        _ => STATUS_UNSUCCESSFUL,
    }
}

/// Entry one enumeration index names, or the status ending the enumeration
/// for an index past the last entry. # C: O(1)
pub fn enumeration_entry<T>(entries: &[T], index: u64) -> Result<&T, u64> {
    usize::try_from(index).ok().and_then(|at| entries.get(at)).ok_or(STATUS_NO_MORE_ENTRIES)
}

/// Subkey names of an enumeration reply. A refusal answers its own status,
/// a deleted key `STATUS_KEY_DELETED`; a lost exchange or another reply is
/// `STATUS_UNSUCCESSFUL`. # C: O(1)
pub(crate) fn keys_reply(reply: Option<crate::nt_registry_frames::Reply>) -> Result<alloc::vec::Vec<syscall::registry_name::Name>, u64> {
    match reply { Some(crate::nt_registry_frames::Reply::Keys(keys)) => Ok(keys), other => Err(listing_status(other)) }
}

/// Values of an enumeration reply, refused as `keys_reply` is. # C: O(1)
pub(crate) fn values_reply(reply: Option<crate::nt_registry_frames::Reply>) -> Result<alloc::vec::Vec<(syscall::registry_name::Name, u32, alloc::vec::Vec<u8>)>, u64> {
    match reply { Some(crate::nt_registry_frames::Reply::Values(values)) => Ok(values), other => Err(listing_status(other)) }
}

fn listing_status(reply: Option<crate::nt_registry_frames::Reply>) -> u64 {
    const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
    match reply { Some(crate::nt_registry_frames::Reply::Failure(code)) => failure_status(code), _ => STATUS_UNSUCCESSFUL }
}

#[cfg(test)]
#[path = "tests/nt_registry_reply.rs"]
mod tests;
