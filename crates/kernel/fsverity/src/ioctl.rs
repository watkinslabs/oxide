//! Canonical fs-verity ioctl numbers and fixed-argument decoding.

use syscall::errno::Errno;

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;
const IOC_TYPESHIFT: u32 = IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const MAGIC_FS: u32 = b'f' as u32;

const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << IOC_DIRSHIFT) | (MAGIC_FS << IOC_TYPESHIFT) | nr | (size << IOC_SIZESHIFT)
}

pub const VERITY_ENABLE_ARG_SIZE: u32 = 128;
pub const VERITY_DIGEST_HEAD_SIZE: u32 = 4;
pub const VERITY_READ_METADATA_SIZE: u32 = 40;
pub const ENABLE_VERITY: u32 = ioc(IOC_WRITE, 133, VERITY_ENABLE_ARG_SIZE);
pub const MEASURE_VERITY: u32 = ioc(IOC_READ | IOC_WRITE, 134, VERITY_DIGEST_HEAD_SIZE);
pub const READ_VERITY_METADATA: u32 =
    ioc(IOC_READ | IOC_WRITE, 135, VERITY_READ_METADATA_SIZE);

pub const VE_VERSION: usize = 0;
pub const VE_HASH_ALGORITHM: usize = 4;
pub const VE_BLOCK_SIZE: usize = 8;
pub const VE_SALT_SIZE: usize = 12;
pub const VE_SALT_PTR: usize = 16;
pub const VE_SIG_SIZE: usize = 24;
pub const VE_RESERVED1: usize = 28;
pub const VE_SIG_PTR: usize = 32;
pub const VE_RESERVED2: usize = 40;
pub const VERITY_ENABLE_VERSION: u32 = 1;
pub const VERITY_MAX_SALT: usize = 32;
pub const VERITY_MAX_SIGNATURE: usize = 16128;

pub const VD_ALGORITHM: usize = 0;
pub const VD_SIZE: usize = 2;
pub const VD_DIGEST: usize = 4;

pub const VRM_TYPE: usize = 0;
pub const VRM_OFFSET: usize = 8;
pub const VRM_LENGTH: usize = 16;
pub const VRM_BUF_PTR: usize = 24;
pub const VRM_RESERVED: usize = 32;
pub const VERITY_METADATA_TYPE_MERKLE_TREE: u64 = 1;
pub const VERITY_METADATA_TYPE_DESCRIPTOR: u64 = 2;
pub const VERITY_METADATA_TYPE_SIGNATURE: u64 = 3;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EnableHead {
    pub hash_algorithm: u32,
    pub block_size: u32,
    pub salt_size: u32,
    pub salt_ptr: u64,
    pub sig_size: u32,
    pub sig_ptr: u64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ReadMetadata {
    pub kind: u64,
    pub offset: u64,
    pub length: u64,
    pub buf_ptr: u64,
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, Errno> {
    let bytes = bytes.get(at..at + 4).ok_or(Errno::Efault)?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64, Errno> {
    let bytes = bytes.get(at..at + 8).ok_or(Errno::Efault)?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

pub fn decode_enable(bytes: &[u8]) -> Result<EnableHead, Errno> {
    if u32_at(bytes, VE_VERSION)? != VERITY_ENABLE_VERSION
        || u32_at(bytes, VE_RESERVED1)? != 0
        || (0..11).any(|index| u64_at(bytes, VE_RESERVED2 + index * 8).unwrap_or(1) != 0)
    { return Err(Errno::Einval); }
    let block_size = u32_at(bytes, VE_BLOCK_SIZE)?;
    if !block_size.is_power_of_two() { return Err(Errno::Einval); }
    let salt_size = u32_at(bytes, VE_SALT_SIZE)?;
    let sig_size = u32_at(bytes, VE_SIG_SIZE)?;
    if salt_size as usize > VERITY_MAX_SALT || sig_size as usize > VERITY_MAX_SIGNATURE {
        return Err(Errno::Emsgsize);
    }
    Ok(EnableHead {
        hash_algorithm: u32_at(bytes, VE_HASH_ALGORITHM)?, block_size, salt_size,
        salt_ptr: u64_at(bytes, VE_SALT_PTR)?, sig_size,
        sig_ptr: u64_at(bytes, VE_SIG_PTR)?,
    })
}

pub fn decode_read_metadata(bytes: &[u8]) -> Result<ReadMetadata, Errno> {
    if u64_at(bytes, VRM_RESERVED)? != 0 { return Err(Errno::Einval); }
    let offset = u64_at(bytes, VRM_OFFSET)?;
    let asked = u64_at(bytes, VRM_LENGTH)?;
    if offset.checked_add(asked).is_none() { return Err(Errno::Einval); }
    let kind = u64_at(bytes, VRM_TYPE)?;
    if !matches!(kind, VERITY_METADATA_TYPE_MERKLE_TREE
        | VERITY_METADATA_TYPE_DESCRIPTOR | VERITY_METADATA_TYPE_SIGNATURE)
    { return Err(Errno::Einval); }
    Ok(ReadMetadata { kind, offset, length: asked.min(i32::MAX as u64),
        buf_ptr: u64_at(bytes, VRM_BUF_PTR)? })
}
