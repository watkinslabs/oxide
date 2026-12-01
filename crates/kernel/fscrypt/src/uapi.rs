//! The numbers file encryption is defined by: modes, policy flags, the stored
//! context's layout, and the derivation contexts that keep one master key's
//! subkeys apart.

/// Cipher modes, as a policy names them.
pub const MODE_AES_256_XTS: u8 = 1;
pub const MODE_AES_256_CTS: u8 = 4;
pub const MODE_AES_128_CBC: u8 = 5;
pub const MODE_AES_128_CTS: u8 = 6;
pub const MODE_SM4_XTS: u8 = 7;
pub const MODE_SM4_CTS: u8 = 8;
pub const MODE_ADIANTUM: u8 = 9;
pub const MODE_AES_256_HCTR2: u8 = 10;
/// Highest mode number the format assigns.
pub const MODE_MAX: u8 = MODE_AES_256_HCTR2;

/// Filename padding, encoded as the low two bits of the flags.
pub const FLAGS_PAD_4: u8 = 0x00;
pub const FLAGS_PAD_8: u8 = 0x01;
pub const FLAGS_PAD_16: u8 = 0x02;
pub const FLAGS_PAD_32: u8 = 0x03;
pub const FLAGS_PAD_MASK: u8 = 0x03;
/// Encrypt with a per-mode key and carry the file's nonce in every IV.
pub const FLAG_DIRECT_KEY: u8 = 0x04;
/// Put the inode number in the IV's high half; key is per (mode, volume).
pub const FLAG_IV_INO_LBLK_64: u8 = 0x08;
/// Add a hash of the inode number to the IV; key is per (mode, volume).
pub const FLAG_IV_INO_LBLK_32: u8 = 0x10;

/// Policy versions. The first one's version BYTE is zero, which is not its
/// name — a policy written with a `1` there is a different, invalid thing.
pub const POLICY_V1: u8 = 0;
pub const POLICY_V2: u8 = 2;
/// Context versions. The v1 CONTEXT is version 1 even though the v1 POLICY is
/// version 0; the two numbering schemes do not agree and never have.
pub const CONTEXT_V1: u8 = 1;
pub const CONTEXT_V2: u8 = 2;

/// Widths of the two ways a policy names its master key.
pub const KEY_DESCRIPTOR_SIZE: usize = 8;
pub const KEY_IDENTIFIER_SIZE: usize = 16;
/// The per-file random value mixed into every derivation and IV.
pub const FILE_NONCE_SIZE: usize = 16;

/// Master key bounds. Below the minimum no mode has its security strength;
/// above the maximum the format has nowhere to put the bytes.
pub const MIN_KEY_SIZE: usize = 16;
pub const MAX_RAW_KEY_SIZE: usize = 64;
/// Largest hardware-wrapped key. Unlike a raw key there is no width the format
/// fixes — how large a wrapped blob is depends on how the controller wraps it
/// — so this is only the bound software imposes.
pub const MAX_HW_WRAPPED_KEY_SIZE: usize = block::crypto::MAX_HW_WRAPPED_KEY_SIZE;
/// Bytes of the secret a controller derives from a hardware-wrapped key, which
/// is what keys every derivation such a key makes.
pub const SW_SECRET_SIZE: usize = block::crypto::SW_SECRET_SIZE;

// ------------------------------------------------------------- ioctl ABI

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;
const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const FS_IOC_MAGIC: u32 = b'f' as u32;

const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << IOC_DIRSHIFT) | (FS_IOC_MAGIC << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT) | (size << IOC_SIZESHIFT)
}
const fn ior(nr: u32, size: u32) -> u32 { ioc(IOC_READ, nr, size) }
const fn iow(nr: u32, size: u32) -> u32 { ioc(IOC_WRITE, nr, size) }
const fn iowr(nr: u32, size: u32) -> u32 { ioc(IOC_READ | IOC_WRITE, nr, size) }

pub const POLICY_V1_SIZE: u32 = 12;
pub const POLICY_V2_SIZE: u32 = 24;
pub const PWSALT_SIZE: u32 = 16;
pub const FILE_NONCE_WIRE_SIZE: u32 = FILE_NONCE_SIZE as u32;
pub const POLICY_EX_STUB_SIZE: u32 = 9;
pub const POLICY_EX_ARG_SIZE: u32 = 32;
pub const KEY_SPECIFIER_SIZE: u32 = 40;
pub const ADD_KEY_ARG_SIZE: u32 = 80;
pub const REMOVE_KEY_ARG_SIZE: u32 = 64;
pub const KEY_STATUS_ARG_SIZE: u32 = 128;

pub const SET_ENCRYPTION_POLICY: u32 = ior(19, POLICY_V1_SIZE);
pub const GET_ENCRYPTION_PWSALT: u32 = iow(20, PWSALT_SIZE);
pub const GET_ENCRYPTION_POLICY: u32 = iow(21, POLICY_V1_SIZE);
pub const GET_ENCRYPTION_POLICY_EX: u32 = iowr(22, POLICY_EX_STUB_SIZE);
pub const ADD_ENCRYPTION_KEY: u32 = iowr(23, ADD_KEY_ARG_SIZE);
pub const REMOVE_ENCRYPTION_KEY: u32 = iowr(24, REMOVE_KEY_ARG_SIZE);
pub const REMOVE_ENCRYPTION_KEY_ALL_USERS: u32 = iowr(25, REMOVE_KEY_ARG_SIZE);
pub const GET_ENCRYPTION_KEY_STATUS: u32 = iowr(26, KEY_STATUS_ARG_SIZE);
pub const GET_ENCRYPTION_NONCE: u32 = ior(27, FILE_NONCE_WIRE_SIZE);

pub const ADD_KEY_SPECIFIER: usize = 0;
pub const ADD_KEY_RAW_SIZE: usize = 40;
pub const ADD_KEY_KEY_ID: usize = 44;
pub const ADD_KEY_FLAGS: usize = 48;
pub const ADD_KEY_RESERVED: usize = 52;
pub const ADD_KEY_RESERVED_WORDS: usize = 7;
pub const ADD_KEY_RAW: usize = 80;
pub const MAX_RAW_KEY: usize = MAX_RAW_KEY_SIZE;
pub const ADD_KEY_FLAG_HW_WRAPPED: u32 = 0x0000_0001;
pub const REMOVE_KEY_SPECIFIER: usize = 0;
pub const REMOVE_KEY_REMOVAL_STATUS: usize = 40;
pub const REMOVE_KEY_RESERVED: usize = 44;
pub const REMOVE_KEY_RESERVED_WORDS: usize = 5;
pub const KEY_STATUS_SPECIFIER: usize = 0;
pub const KEY_STATUS_RESERVED: usize = 40;
pub const KEY_STATUS_RESERVED_WORDS: usize = 6;
pub const KEY_STATUS_STATUS: usize = 64;
pub const KEY_STATUS_FLAGS: usize = 68;
pub const KEY_STATUS_USER_COUNT: usize = 72;
pub const KEY_STATUS_OUT_RESERVED: usize = 76;
pub const KEY_STATUS_OUT_RESERVED_WORDS: usize = 13;
pub const POLICY_EX_SIZE_FIELD: usize = 0;
pub const POLICY_EX_POLICY: usize = 8;
pub const SPEC_TYPE: usize = 0;
pub const SPEC_RESERVED: usize = 4;
pub const SPEC_UNION: usize = 8;
pub const KEY_SPEC_TYPE_DESCRIPTOR: u32 = 1;
pub const KEY_SPEC_TYPE_IDENTIFIER: u32 = 2;
pub const KEY_REMOVAL_STATUS_FLAG_FILES_BUSY: u32 = 0x01;
pub const KEY_REMOVAL_STATUS_FLAG_OTHER_USERS: u32 = 0x02;
pub const KEY_STATUS_ABSENT: u32 = 1;
pub const KEY_STATUS_PRESENT: u32 = 2;
pub const KEY_STATUS_INCOMPLETELY_REMOVED: u32 = 3;
pub const KEY_STATUS_FLAG_ADDED_BY_SELF: u32 = 0x01;
/// Keyring type whose payload supplies an fscrypt master key by serial.
pub const PROVISIONING_KEY_TYPE: &str = "fscrypt-provisioning";
/// Type and flags words preceding key bytes in a provisioning payload.
pub const PROVISIONING_PAYLOAD_HEAD: usize = 8;

// ------------------------------------------------------------ context layout

/// v1 context: version, two modes, flags, the 8-byte descriptor, the nonce.
pub const CTX_VERSION: usize = 0;
pub const CTX_CONTENTS_MODE: usize = 1;
pub const CTX_FILENAMES_MODE: usize = 2;
pub const CTX_FLAGS: usize = 3;
pub const CTX_V1_DESCRIPTOR: usize = 4;
pub const CTX_V1_NONCE: usize = CTX_V1_DESCRIPTOR + KEY_DESCRIPTOR_SIZE;
pub const CONTEXT_V1_SIZE: usize = CTX_V1_NONCE + FILE_NONCE_SIZE;

/// v2 context: the same head, then the data-unit size, three reserved bytes,
/// the 16-byte identifier, the nonce.
pub const CTX_V2_LOG2_DU: usize = 4;
pub const CTX_V2_RESERVED: usize = 5;
pub const CTX_V2_RESERVED_LEN: usize = 3;
pub const CTX_V2_IDENTIFIER: usize = CTX_V2_RESERVED + CTX_V2_RESERVED_LEN;
pub const CTX_V2_NONCE: usize = CTX_V2_IDENTIFIER + KEY_IDENTIFIER_SIZE;
pub const CONTEXT_V2_SIZE: usize = CTX_V2_NONCE + FILE_NONCE_SIZE;

const _: () = assert!(CONTEXT_V1_SIZE == 28);
const _: () = assert!(CONTEXT_V2_SIZE == 40);

/// The attribute the context is stored under, within the encryption index.
pub const XATTR_NAME: &[u8] = b"c";

// ------------------------------------------------- key-derivation contexts

/// First byte of every derivation's info string, so no two purposes can
/// derive the same bytes from one master key.
pub const HKDF_KEY_IDENTIFIER: u8 = 1;
pub const HKDF_PER_FILE_ENC_KEY: u8 = 2;
pub const HKDF_DIRECT_KEY: u8 = 3;
pub const HKDF_IV_INO_LBLK_64_KEY: u8 = 4;
pub const HKDF_DIRHASH_KEY: u8 = 5;
pub const HKDF_IV_INO_LBLK_32_KEY: u8 = 6;
pub const HKDF_INODE_HASH_KEY: u8 = 7;
/// The name of a HARDWARE-WRAPPED key, derived under its own context so that
/// a wrapped key and a raw key can never share a name.
///
/// A wrapped key's derivations are keyed by the secret the controller derived
/// from it, not by the key itself. Anyone who learned that secret could add it
/// as an ordinary raw key; without a separate context the two would produce
/// the same name, and a policy naming one would be satisfied by the other.
pub const HKDF_KEY_IDENTIFIER_FOR_HW_WRAPPED: u8 = 8;

/// The prefix every derivation's info string carries, terminator included.
pub const HKDF_PREFIX: &[u8] = b"fscrypt\0";

// ------------------------------------------------------------------- names

/// Shortest filename message. A shorter name is zero-padded up to this before
/// it is encrypted, so no ciphertext name is ever shorter.
pub const FNAME_MIN_MSG_LEN: usize = 16;

/// A no-key name carries the directory hash, up to this many ciphertext
/// bytes, and — only when the ciphertext is longer — a digest of the rest.
pub const NOKEY_BYTES: usize = 149;
pub const NOKEY_DIRHASH: usize = 8;
pub const NOKEY_SHA256: usize = 32;
pub const NOKEY_NAME_MAX: usize = NOKEY_DIRHASH + NOKEY_BYTES + NOKEY_SHA256;
/// The same, once base64url-encoded; it must fit a name.
pub const NOKEY_NAME_MAX_ENCODED: usize = (NOKEY_NAME_MAX * 4).div_ceil(3);

const _: () = assert!(NOKEY_NAME_MAX == 189);
const _: () = assert!(NOKEY_NAME_MAX_ENCODED == 252);
/// Largest filename supported by the fscrypt userspace encoding.
pub const NAME_MAX: usize = 255;
const _: () = assert!(NOKEY_NAME_MAX_ENCODED <= NAME_MAX);

/// Widest IV any mode uses.
pub const MAX_IV_SIZE: usize = 32;

/// Smallest log2 data-unit size a policy may name.
pub const MIN_LOG2_DATA_UNIT_SIZE: u8 = 9;
