//! Shared on-disk fs-verity descriptor and Merkle-tree constants.

pub const U16_LEN: usize = 2;
pub const U32_LEN: usize = 4;
pub const U64_LEN: usize = 8;

pub const MAX_ROOT_HASH: usize = 64;
pub const MAX_SALT: usize = 32;
pub const RESERVED_LEN: usize = 144;

pub const D_VERSION: usize = 0;
pub const D_HASH_ALGORITHM: usize = D_VERSION + 1;
pub const D_LOG_BLOCKSIZE: usize = D_HASH_ALGORITHM + 1;
pub const D_SALT_SIZE: usize = D_LOG_BLOCKSIZE + 1;
pub const D_SIG_SIZE: usize = D_SALT_SIZE + 1;
pub const D_DATA_SIZE: usize = D_SIG_SIZE + U32_LEN;
pub const D_ROOT_HASH: usize = D_DATA_SIZE + U64_LEN;
pub const D_SALT: usize = D_ROOT_HASH + MAX_ROOT_HASH;
pub const D_RESERVED: usize = D_SALT + MAX_SALT;
pub const DESCRIPTOR_SIZE: usize = D_RESERVED + RESERVED_LEN;

pub const DESCRIPTOR_VERSION: u8 = 1;
pub const MAX_DESCRIPTOR_SIZE: usize = 16384;

pub const HASH_ALG_SHA256: u8 = 1;
pub const HASH_ALG_SHA512: u8 = 2;
pub const SHA256_DIGEST_SIZE: usize = 32;
pub const SHA512_DIGEST_SIZE: usize = 64;

pub const MIN_DIGESTS_PER_BLOCK: u64 = 2;
pub const MIN_LOG_BLOCKSIZE: u8 = 10;
pub const MAX_LEVELS: u32 = 8;
