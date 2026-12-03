//! Reading and writing the fixed argument structures byte by byte.
//!
//! Every structure is handled as bytes rather than as a repr-C type, because
//! the layout is the ABI: a field that moves because the compiler chose
//! different padding would change what a caller's memory means, and no test
//! could see it. Offsets come from [`super::uapi`], which derives the command
//! numbers from the same sizes, so the two cannot disagree.
//!
//! A payload shorter than the structure it must hold is reported as a faulted
//! access, which is what a caller that passed such a buffer would have got.

use alloc::vec::Vec;

use syscall::errno::Errno;

use super::uapi::*;

/// Little-endian sixteen-bit field at `at`. # C: O(1)
pub fn u16_at(b: &[u8], at: usize) -> Result<u16, Errno> {
    let s = b.get(at..at + 2).ok_or(Errno::Efault)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

/// Little-endian thirty-two-bit field at `at`. # C: O(1)
pub fn u32_at(b: &[u8], at: usize) -> Result<u32, Errno> {
    let s = b.get(at..at + 4).ok_or(Errno::Efault)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Little-endian sixty-four-bit field at `at`. # C: O(1)
pub fn u64_at(b: &[u8], at: usize) -> Result<u64, Errno> {
    let s = b.get(at..at + 8).ok_or(Errno::Efault)?;
    let mut w = [0u8; 8];
    w.copy_from_slice(s);
    Ok(u64::from_le_bytes(w))
}

/// A single byte at `at`. # C: O(1)
pub fn u8_at(b: &[u8], at: usize) -> Result<u8, Errno> {
    b.get(at).copied().ok_or(Errno::Efault)
}

/// `n` bytes starting at `at`. # C: O(n)
pub fn bytes_at(b: &[u8], at: usize, n: usize) -> Result<&[u8], Errno> {
    b.get(at..at + n).ok_or(Errno::Efault)
}

/// Store a little-endian thirty-two-bit field. # C: O(1)
pub fn put_u32(b: &mut [u8], at: usize, v: u32) -> Result<(), Errno> {
    let s = b.get_mut(at..at + 4).ok_or(Errno::Efault)?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Store a little-endian sixty-four-bit field. # C: O(1)
pub fn put_u64(b: &mut [u8], at: usize, v: u64) -> Result<(), Errno> {
    let s = b.get_mut(at..at + 8).ok_or(Errno::Efault)?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Store a little-endian sixteen-bit field. # C: O(1)
pub fn put_u16(b: &mut [u8], at: usize, v: u16) -> Result<(), Errno> {
    let s = b.get_mut(at..at + 2).ok_or(Errno::Efault)?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// The extended file-attribute record, as both directions carry it.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub struct FsxAttr {
    pub xflags: u32,
    pub extsize: u32,
    pub nextents: u32,
    pub projid: u32,
    pub cowextsize: u32,
}

/// Decode the extended file-attribute record. # C: O(1)
pub fn fsxattr(b: &[u8]) -> Result<FsxAttr, Errno> {
    // The trailing pad must be zero for the same reason the reserved words
    // must be: a later field defined there would otherwise arrive already set.
    for i in 0..8 {
        if u8_at(b, FSX_PAD + i)? != 0 { return Err(Errno::Einval); }
    }
    Ok(FsxAttr {
        xflags: u32_at(b, FSX_XFLAGS)?,
        extsize: u32_at(b, FSX_EXTSIZE)?,
        nextents: u32_at(b, FSX_NEXTENTS)?,
        projid: u32_at(b, FSX_PROJID)?,
        cowextsize: u32_at(b, FSX_COWEXTSIZE)?,
    })
}

/// Encode the extended file-attribute record. # C: O(1)
pub fn put_fsxattr(fa: &FsxAttr) -> Result<Vec<u8>, Errno> {
    let mut b = alloc::vec![0u8; FSXATTR_SIZE as usize];
    put_u32(&mut b, FSX_XFLAGS, fa.xflags)?;
    put_u32(&mut b, FSX_EXTSIZE, fa.extsize)?;
    put_u32(&mut b, FSX_NEXTENTS, fa.nextents)?;
    put_u32(&mut b, FSX_PROJID, fa.projid)?;
    put_u32(&mut b, FSX_COWEXTSIZE, fa.cowextsize)?;
    Ok(b)
}

/// What a caller asked for when turning verity on, with the salt and the
/// signature already fetched from the buffers the argument named.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerityEnable {
    pub hash_algorithm: u32,
    pub block_size: u32,
    pub salt: Vec<u8>,
    pub sig: Vec<u8>,
}

/// The two lengths and two addresses the enable argument names, which the
/// copy layer needs before it can fetch either buffer. # C: O(1)
pub fn verity_enable_head(b: &[u8]) -> Result<VerityEnableHead, Errno> {
    fsverity::ioctl::decode_enable(b)
}

/// The fixed part of the verity-enable argument.
pub type VerityEnableHead = fsverity::ioctl::EnableHead;

/// What the read-metadata argument names.
pub type ReadMetadata = fsverity::ioctl::ReadMetadata;

/// Decode the read-metadata argument. # C: O(1)
pub fn read_metadata(b: &[u8]) -> Result<ReadMetadata, Errno> {
    fsverity::ioctl::decode_read_metadata(b)
}

#[cfg(test)]
#[path = "../tests/ioctl/arg.rs"]
mod tests;
