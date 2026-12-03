//! API-set namespace schema v6 layout: byte offsets within the namespace,
//! all relative to its first byte.

/// Name of the schema module's namespace section.
pub const SECTION_NAME: [u8; 8] = *b".apiset\0";
/// The system module that carries the namespace.
pub const SCHEMA_MODULE: &[u8] = b"apisetschema.dll";
/// `API_SET_NAMESPACE.Version` this layout describes.
pub const NAMESPACE_VERSION: u32 = 6;
/// Extension the loader supplies to an import name that has none.
pub const DLL_SUFFIX: &[u8] = b".dll";
/// Contract name prefixes, compared case-insensitively.
pub const CONTRACT_PREFIXES: [&[u8]; 2] = [b"api-", b"ext-"];
pub const CONTRACT_PREFIX_UNITS: usize = 4;

// API_SET_NAMESPACE
pub const HDR_VERSION: usize = 0;
pub const HDR_SIZE: usize = 4;
pub const HDR_COUNT: usize = 12;
pub const HDR_ENTRY_OFFSET: usize = 16;
pub const HDR_HASH_OFFSET: usize = 20;
pub const HDR_HASH_FACTOR: usize = 24;
pub const HEADER_BYTES: usize = 28;
// API_SET_HASH_ENTRY
pub const HASH_INDEX: usize = 4;
pub const HASH_ENTRY_BYTES: usize = 8;
// API_SET_NAMESPACE_ENTRY
pub const ENTRY_NAME_OFFSET: usize = 4;
pub const ENTRY_NAME_LENGTH: usize = 8;
pub const ENTRY_HASHED_LENGTH: usize = 12;
pub const ENTRY_VALUE_OFFSET: usize = 16;
pub const ENTRY_VALUE_COUNT: usize = 20;
pub const ENTRY_BYTES: usize = 24;
// API_SET_VALUE_ENTRY
pub const VALUE_NAME_OFFSET: usize = 4;
pub const VALUE_NAME_LENGTH: usize = 8;
pub const VALUE_VALUE_OFFSET: usize = 12;
pub const VALUE_VALUE_LENGTH: usize = 16;
pub const VALUE_BYTES: usize = 20;
