use crate::VfsError;

/// Block-unit request passed across the VFS/filesystem boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoveExtentRequest {
    pub orig_start: u64,
    pub donor_start: u64,
    pub len: u64,
}

/// Backend result keeps Linux partial progress alongside a final errno.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoveExtentOutcome {
    pub moved_len: u64,
    pub error: Option<VfsError>,
}

impl MoveExtentOutcome {
    /// Construct a failed operation with no progress. # C: O(1)
    pub const fn error(error: VfsError) -> Self { Self { moved_len: 0, error: Some(error) } }

    /// Construct a successful operation. # C: O(1)
    pub const fn success(moved_len: u64) -> Self { Self { moved_len, error: None } }
}
