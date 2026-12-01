// Module manifest:
// - parse: option-table coverage + journalled-quota-file name rules.
// - consistency: every rejected option combination and its errno.
// - apply: how an accepted context lands on superblock quota option state.

mod parse;
mod consistency;
mod apply;
mod behaviour;

use alloc::string::String;

use super::{Ext4MountOpts, Ext4Features, Ext4SbOpts};

/// Filesystem with neither the QUOTA nor the PROJECT feature. # C: O(1)
pub(super) fn plain() -> Ext4Features { Ext4Features::default() }
/// Filesystem with the PROJECT feature only. # C: O(1)
pub(super) fn project() -> Ext4Features { Ext4Features { project: true, ..Default::default() } }
/// Filesystem with kernel-owned hidden quota inodes. # C: O(1)
pub(super) fn hidden() -> Ext4Features { Ext4Features { quota: true, project: true, ..Default::default() } }
/// Filesystem with the ENCRYPT feature. # C: O(1)
pub(super) fn encrypted() -> Ext4Features { Ext4Features { encrypt: true, ..Default::default() } }

/// Parse + intra-string validation, the pre-superblock half of a mount. # C: O(len)
pub(super) fn parsed(data: &str) -> vfs::KResult<Ext4MountOpts> {
    let mut o = Ext4MountOpts::parse(data)?;
    o.validate()?;
    Ok(o)
}

/// Live superblock state carrying `names` and `fmt`. # C: O(1)
pub(super) fn live(names: [Option<&str>; 3], fmt: u32, mount_opt: u32) -> Ext4SbOpts {
    Ext4SbOpts {
        mount_opt,
        qf_names: names.map(|n| n.map(String::from)),
        jquota_fmt: fmt,
        behaviour: Default::default(),
        ..Default::default()
    }
}
