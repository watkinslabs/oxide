//! Creating a name in a directory, as one operation.
//!
//! Linux `vfs_create` is inseparable from `d_instantiate`: the backend makes
//! the object and the same call publishes it under the negative dentry the
//! lookup left behind. Anything that creates through the directory inode alone
//! leaves that negative in place, and every later lookup of the name reports
//! `ENOENT` for an object that is sitting in the directory.
//!
//! Every in-kernel creator goes through here so there is one place that
//! sequence lives, and no caller has to remember to repair the cache after the
//! fact.

use alloc::sync::Arc;

use crate::dentry::Dentry;
use crate::inode::InodeRef;
use crate::inode_ops::CreateCtx;
use crate::types::KResult;

use super::may_create::may_create;
use super::types::VfsPath;

/// Create `name` in `dir` and publish it.
///
/// The permission gate, the directory lock the backend runs under, the cache
/// publication and the notification are one unit: a caller cannot take the
/// object without the name being reachable.
/// # C: O(1) + backend create
pub fn vfs_create_at(dir: &VfsPath, name: &str, mode: u32, ctx: &CreateCtx<'_>)
    -> KResult<(InodeRef, Arc<Dentry>)>
{
    let _write = crate::mount::mount_write_guard(dir.mnt_id)?;
    may_create(&dir.inode, ctx.cred)?;
    // A new name changes the directory, so a delegation holder's cached listing
    // must be recalled before the object appears. After the permission gate: a
    // caller who may not create here must not be able to recall someone else's
    // delegation. One place, so every in-kernel creator does it.
    crate::file::break_deleg(&dir.inode)?;
    // The parent's `i_rwsem` is held EXCLUSIVE across the backend create, so a
    // second creator of the same name sees the first one's entry.
    let _dir_lock = dir.inode.inode_lock();
    dir.inode.check_live_dir()?;
    let inode = dir.inode.create_child_unchecked(name, mode, ctx)?;
    crate::namei::inode_created(&dir.inode, &inode, name);
    let dentry = crate::file::publish_open_dentry(&dir.dentry, name, inode);
    let inode = dentry.inode().ok_or(crate::VfsError::Enoent)?;
    drop(_dir_lock);
    crate::file::fire_dirent_create(&dir.inode, name, false);
    Ok((inode, dentry))
}
