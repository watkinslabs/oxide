//! Vblank wait limits (`47§11`).

/// `WAIT_VBLANK` gives up with `EBUSY` after this long without its vblank.
pub const WAIT_VBLANK_TIMEOUT_NS: u64 = 3_000_000_000;
/// A blocking commit's wait for its own or the previous commit's vblank.
pub const FLIP_DONE_TIMEOUT_NS: u64 = 10_000_000_000;
