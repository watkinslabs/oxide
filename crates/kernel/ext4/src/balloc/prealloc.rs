//! Module manifest. Inode and group preallocation own allocated, unconsumed blocks.
//! Locality identifies the allocating CPU. Claim, discard and reclaim own
//! bitmap admission, release and pressure-driven recovery of unused space.

mod claim;
mod discard;
mod group;
mod grant;
mod inode;
mod locality;
mod reclaim;

pub(crate) use group::{GroupPrealloc, group_prealloc_order, trim_group_preallocations};
pub(crate) use grant::{PreallocOwner, PreallocRequest, unclaimed_cluster_blocks};
pub(crate) use inode::{InodePrealloc, InodePaLease};
pub(crate) use locality::{locality_cpu, locality_cpu_count};

#[cfg(test)]
#[path = "prealloc/tests/reservations.rs"]
mod tests;

#[cfg(test)]
#[path = "prealloc/tests/leases.rs"]
mod inode_pa_leases;
