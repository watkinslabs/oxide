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
use crate::types::{KResult, VfsError};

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
    let (inode, dentry, _) = vfs_open_create_at(dir, name, mode, ctx, true)?;
    Ok((inode, dentry))
}

fn require_negative(dir: &InodeRef, name: &str) -> KResult<()> {
    match dir.lookup(name) {
        Err(VfsError::Enoent) => Ok(()),
        Ok(_) => Err(VfsError::Eexist),
        Err(error) => Err(error),
    }
}

/// Open-or-create a regular file with the final lookup serialized by the parent lock.
/// # C: O(N directory entries) + backend create
pub fn vfs_open_create_at(
    dir: &VfsPath,
    name: &str,
    mode: u32,
    ctx: &CreateCtx<'_>,
    exclusive: bool,
) -> KResult<(InodeRef, Arc<Dentry>, bool)> {
    // Preserve Linux O_CREAT on an existing file on a read-only mount: defer
    // the writer result until the locked lookup proves creation is necessary.
    let write = dir.write_guard();
    let _dir_lock = dir.inode().inode_lock();
    dir.inode().check_live_dir()?;
    match dir.inode().lookup(name) {
        Ok(existing) => {
            if exclusive { return Err(VfsError::Eexist); }
            let dentry = crate::file::publish_open_dentry(&dir.dentry(), name, existing);
            let inode = dentry.inode().ok_or(VfsError::Enoent)?;
            return Ok((inode, dentry, false));
        }
        Err(VfsError::Enoent) => {}
        Err(error) => return Err(error),
    }
    let _write = write?;
    may_create(&dir.inode(), ctx.cred)?;
    crate::file::break_deleg(&dir.inode())?;
    let inode = dir.inode().create_child_unchecked(name, mode, ctx)?;
    crate::namei::inode_created(&dir.inode(), &inode, name);
    let dentry = crate::file::publish_open_dentry(&dir.dentry(), name, inode);
    let inode = dentry.inode().ok_or(VfsError::Enoent)?;
    drop(_dir_lock);
    crate::file::fire_dirent_create(&dir.inode(), name, false);
    Ok((inode, dentry, true))
}

/// Create a directory after the final lookup under the parent's exclusive lock. # C: O(1) + backend mkdir
pub fn vfs_mkdir_at(dir: &VfsPath, name: &str, mode: u32, ctx: &CreateCtx<'_>)
    -> KResult<(InodeRef, Arc<Dentry>)>
{
    let write = dir.write_guard();
    let _dir_lock = dir.inode().inode_lock();
    dir.inode().check_live_dir()?;
    require_negative(&dir.inode(), name)?;
    let _write = write?;
    may_create(&dir.inode(), ctx.cred)?;
    crate::file::break_deleg(&dir.inode())?;
    let inode = dir.inode().mkdir_unchecked(name, mode, ctx)?;
    crate::namei::inode_created(&dir.inode(), &inode, name);
    let dentry = crate::file::publish_open_dentry(&dir.dentry(), name, inode);
    let inode = dentry.inode().ok_or(VfsError::Enoent)?;
    drop(_dir_lock);
    crate::file::fire_dirent_create(&dir.inode(), name, true);
    Ok((inode, dentry))
}
