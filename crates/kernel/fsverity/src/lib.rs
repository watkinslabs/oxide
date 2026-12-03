#![no_std]

extern crate alloc;

use syscall::errno::Errno;

pub mod descriptor;
pub mod info;
pub mod ioctl;
pub mod merkle;
pub mod signature;
pub mod uapi;
pub mod walk;

pub use descriptor::Descriptor;
pub use info::Info;
pub use signature::Policy;

pub const METADATA_ALIGN: u64 = 65536;

/// First byte at which a filesystem may store hidden verity metadata. # C: O(1)
pub fn metadata_pos(size: u64) -> u64 {
    size.checked_next_multiple_of(METADATA_ALIGN).unwrap_or(u64::MAX)
}

/// Why shared fs-verity metadata or verification could not be used.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum VerityError {
    UnknownFormat,
    NoDescriptor,
    TruncatedDescriptor,
    DescriptorTooLarge,
    Corrupted,
    ReservedSet,
    BadSalt,
    SignatureOverflow,
    UnsupportedHash,
    BadBlockSize,
    TooManyLevels,
    SizeMismatch,
    ReadOnlyFile,
    AlreadyEnabled,
    SignatureRequired,
    NoKey,
    BadSignature,
    MalformedSignature,
}

impl VerityError {
    /// Linux errno corresponding to a shared fs-verity refusal. # C: O(1)
    pub fn errno(self) -> Errno {
        match self {
            Self::ReadOnlyFile => Errno::Eperm,
            Self::AlreadyEnabled => Errno::Eexist,
            Self::DescriptorTooLarge => Errno::Emsgsize,
            Self::Corrupted => Errno::Euclean,
            Self::NoDescriptor => Errno::Enodata,
            Self::SignatureRequired => Errno::Eperm,
            Self::NoKey => Errno::Enokey,
            Self::BadSignature => Errno::Ekeyrejected,
            Self::MalformedSignature => Errno::Ebadmsg,
            _ => Errno::Einval,
        }
    }
}
