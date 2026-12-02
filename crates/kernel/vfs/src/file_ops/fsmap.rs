//! Typed filesystem reverse-map boundary; ABI usercopy remains in syscalls.

/// One GETFSMAP search key in userspace byte units. # C: O(1)
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FsmapKey {
    pub device: u32,
    pub flags: u32,
    pub physical: u64,
    pub owner: u64,
    pub offset: u64,
    pub length: u64,
}

/// Validated GETFSMAP request. # C: O(1)
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FsmapRequest {
    pub iflags: u32,
    pub count: u32,
    pub low: FsmapKey,
    pub high: FsmapKey,
}

/// One reverse-map record in userspace byte units. # C: O(1)
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FsmapRecord {
    pub device: u32,
    pub flags: u32,
    pub physical: u64,
    pub owner: u64,
    pub offset: u64,
    pub length: u64,
}

/// Backend completion state; a full caller buffer is successful pagination. # C: O(1)
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FsmapSummary {
    pub entries: u32,
    pub oflags: u32,
    pub complete: bool,
}

pub const FMH_OF_DEV_T: u32 = 1;
pub const FMR_OF_SPECIAL_OWNER: u32 = 0x10;
pub const FMR_OF_LAST: u32 = 0x20;
