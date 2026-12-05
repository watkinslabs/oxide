use syscall::registry_wire;
/// Database format 6: format 5's records, every Unix-id SID in the
/// domain-relative form (`ntsec::sid::unix_id`).
pub(crate) const MAGIC: &[u8; 8] = b"OXREG\0\x06\0";
/// Database format 5: format 4's records with every key path, value name
/// and class held as WTF-8, so a name keeps any UTF-16 unit sequence; its
/// Unix-id SIDs are `S-1-5-21-<id>`. Read only to upgrade it.
pub(crate) const MAGIC_V5: &[u8; 8] = b"OXREG\0\x05\0";
/// Database format 4 (UTF-8 names), read only to upgrade it.
pub(crate) const MAGIC_V4: &[u8; 8] = b"OXREG\0\x04\0";
/// Database format 3 (no flags), read only to upgrade it.
pub(crate) const MAGIC_V3: &[u8; 8] = b"OXREG\0\x03\0";
/// Key record flag: the key is a symbolic link.
pub(crate) const KEY_FLAG_LINK: u8 = 0x1;
/// Database format 2 (descriptors, no class or time), read only to upgrade it.
pub(crate) const MAGIC_V2: &[u8; 8] = b"OXREG\0\x02\0";
/// Database format 1, read only to upgrade it (`persist`).
pub(crate) const MAGIC_V1: &[u8; 8] = b"OXREG\0\x01\0";
pub(crate) const SUBTREE_MAGIC: &[u8; 8] = b"OXHIVE\0\x01";
pub(crate) const MAX_RECORDS: u32 = 1 << 20;
pub(crate) const MAX_BYTES: u32 = 1 << 24;
pub(crate) const MAX_FRAME: usize = registry_wire::MAX_FRAME;

pub const REG_NOTIFY_CHANGE_NAME: u64 = 0x0000_0001;
pub const REG_NOTIFY_CHANGE_LAST_SET: u64 = 0x0000_0004;

/// Longest a committed-looking mutation may sit only in the live store before
/// the owner writes it back. A hive set is not a commit; the lazy writer
/// bounds how much an abrupt loss of the owner can discard, so the per-set
/// whole-database write it replaces is not needed for durability.
pub(crate) const LAZY_FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// First allocated key handle; predefined root handles sit below it.
pub(crate) const FIRST_HANDLE: u64 = 0x1000;

/// Longest key name element, in UTF-16 units.
pub(crate) const MAX_KEY_NAME_UNITS: usize = 256;
