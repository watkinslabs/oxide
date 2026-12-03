//! The on-disk numbers of verity metadata.

pub use fsverity::uapi::*;

/// The attribute value stored on a verity inode is a POINTER to the
/// descriptor, not the descriptor. The descriptor must be protected the same
/// way the file's data is, and an attribute is not, so only a location as
/// wide as this lives there.
pub const LOC_VERSION: usize = 0;
pub const LOC_SIZE: usize = LOC_VERSION + U32_LEN;
pub const LOC_POS: usize = LOC_SIZE + U32_LEN;
/// Bytes of the location record. A value of any other length is a format
/// this build does not know rather than a truncated one.
pub const LOCATION_SIZE: usize = LOC_POS + U64_LEN;
/// The one location layout that exists.
pub const LOCATION_VERSION: u32 = 1;

/// The name the location is stored under, within the verity attribute index.
pub const XATTR_NAME: &[u8] = b"v";

/// Alignment the metadata starts at past the file's data.
///
/// Not the block size: the boundary is chosen so the layout is identical on a
/// machine with far larger pages, and the gap it leaves is a hole rather than
/// allocated space.
pub use fsverity::METADATA_ALIGN;
