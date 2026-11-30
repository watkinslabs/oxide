//! Module manifest. Inode and group preallocation retain unconsumed blocks.
//! Locality identifies the allocating CPU. Claim, discard and reclaim own
//! bitmap admission, release and pressure-driven recovery of unused space.

mod claim;
mod discard;
mod group;
mod inode;
mod locality;
mod reclaim;

pub(crate) use group::GroupPrealloc;
pub(crate) use inode::InodePrealloc;
pub(crate) use locality::{locality_cpu, locality_cpu_count};

#[cfg(test)]
#[path = "prealloc/tests/reservations.rs"]
mod tests;
