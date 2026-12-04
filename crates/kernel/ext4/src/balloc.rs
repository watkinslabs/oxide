//! Module manifest. Request placement, group grants, bitmap geometry, free-space
//! counters and run selection each have one owner. Assigned blocks and frees
//! use the same counters. Preallocation and reserve admission govern requests.

mod assigned;
mod bitmap;
mod counters;
mod free;
mod free_pending;
mod group;
pub(crate) mod prealloc;
mod request;
pub mod reserve;
mod runs;
pub mod scan;
mod trim;

pub(crate) use bitmap::init_block_bitmap_for_group;
pub use bitmap::group_first_block;
pub(crate) use counters::FreeCount;
pub use crate::mount::MountStateGuard;
#[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
pub(crate) use request::log_alloc_no_space;
pub use runs::find_first_clear;

#[cfg(test)]
#[path = "balloc/tests/bitmap.rs"]
mod tests;
