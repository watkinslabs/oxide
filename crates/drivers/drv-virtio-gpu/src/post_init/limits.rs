/// A probe-time command (display info, EDID, capsets) may wait as long as
/// the standard display probe; runtime commands have no deadline.
pub(super) const BOOT_COMPLETION_TIMEOUT_NS: u64 = 5_000_000_000;
/// Ctrl commands one device keeps in flight at once (one DMA slot each).
pub(super) const CTRL_INFLIGHT: usize = 16;
/// Cursor commands one device keeps in flight at once.
pub(super) const CURSOR_INFLIGHT: usize = 16;
