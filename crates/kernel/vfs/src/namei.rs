//! `path_lookup` per `docs/16§3` — the single component-walking name
//! resolver, structured around a Linux-style `Nameidata`.
//!
//! Module manifest:
//! - `types`: lookup flags, credentials, resolved path, link targets.
//! - `permission`: Linux DAC core (`generic_permission`, POSIX ACLs,
//!   `inode_permission`, `may_lookup`, `may_open`).
//! - `create`: `vfs_create` + `d_instantiate` as one operation.
//! - `may_create` / `may_delete` / `may_link` / `may_rename`: the namespace
//!   mutation gates, one file per Linux `may_*` contract.
//! - `traverse`: mount crossing, `..`, negative-cache gate, lexical component queue.
//! - `walk`: `Nameidata` state and component-walk engine.
//! - `root`: global root provider plus absolute resolve/mount-identification helpers.
//! - `lookup`: public lookup wrapper entry points.
//! - `casefold`: stored spelling of one component for a case-insensitive walk
//!   on a filesystem carrying no case-folding index of its own.

mod casefold;
mod child;
mod create;
mod group_list;
mod device_permission;
mod lookup;
mod may_create;
mod may_delete;
mod may_link;
mod may_rename;
mod permission;
mod path;
mod root;
mod traverse;
mod state;
mod types;
mod walk;

#[cfg(test)]
#[path = "namei/tests.rs"]
mod tests;

pub use lookup::{mount_target_from_resolved_path, mountpoint_lookup_at_root_cred, path_lookup, path_lookup_at_cred, path_lookup_owned_cred, mountpoint_lookup_owned_cred, path_lookup_at_root_cred, path_lookup_cred, path_lookup_path};
pub use create::{vfs_create_at, vfs_mkdir_at, vfs_open_create_at};
pub use device_permission::{device_permission, may_open_dev_mount, may_open_dev, set_device_permission_hook, DevicePermissionHook};
pub use permission::{generic_permission, generic_permission_idmapped, inode_permission, inode_permission_idmapped, may_open, may_open_at, may_open_idmapped,
                     set_inode_mac_hook, set_inode_create_hook, set_inode_instantiated_hook,
                     set_inode_init_security_anon_hook, inode_init_security_anon,
                     inode_created, inode_instantiated, notify_inode_created, InodeMacHook,
                     InodeCreateHook, InodeInstantiateHook, InodeInitSecurityAnonHook, OpenIntent};
pub use may_create::{may_create, may_create_in_sticky};
pub use may_delete::{may_delete, may_delete_dentry};
pub use may_link::{may_link, may_link_source, may_linkat};
pub use may_rename::{may_rename, rename_flags_check, RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT};
pub use root::{read_abs, read_abs_flags, resolve_abs, resolve_abs_flags, resolve_path_dentry, root_dentry, set_root_dentry_provider, walk_to_mount};
pub use group_list::GroupList;
pub use types::{Cred, LastType, LinkTarget, LookupFlags, MountTarget, VfsPath, MAX_NESTED_LINKS, MAX_SYMLINK_DEPTH, MAY_EXEC, MAY_NOT_BLOCK, MAY_READ, MAY_WRITE, S_IALLUGO, S_ISGID, S_ISUID, S_IXGRP};
pub use state::Nameidata;

/// Return the stored spelling of a case-insensitive directory entry. NT
/// namespace mutation callers use this after resolving a Windows path so a
/// subsequent Linux-owned mutation can address the same on-disk name.
pub fn stored_name_casefold(dir: &crate::Inode, wanted: &str) -> Option<alloc::string::String> {
    casefold::stored_name(dir, wanted)
}

pub(super) use permission::may_lookup;
pub(super) use traverse::{components, dotdot_step, follow_mount_down, neg_cache_ok,
                           neg_cache_recheck, WalkFrame};
pub(super) use state::WalkOutcome;
