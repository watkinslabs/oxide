//! No EFI runtime-services path on this architecture.

use super::uapi::{EfiTime, EfiTimeCap};

/// # C: O(1)
pub fn init(_fw: &::fdt::EfiFirmware) -> bool { false }
/// # C: O(1)
pub fn init_from_fdt() -> bool { false }
/// # C: O(1)
pub fn supported(_mask: u32) -> bool { false }
/// # C: O(1)
pub fn get_time() -> Option<(EfiTime, EfiTimeCap)> { None }
/// # C: O(1)
pub fn set_time(_t: &EfiTime) -> Option<u64> { None }
