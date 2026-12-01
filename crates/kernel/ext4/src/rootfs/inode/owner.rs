use vfs::{CreateCtx, Inode};

impl crate::Mount {
    /// Decide new inode ownership before quota charging and ACL inheritance.
    /// The caller applies the umask along with the inherited ACL.
    /// # C: O(group membership and idmap extents)
    pub(super) fn new_inode_owner(&self, ctx: &CreateCtx, parent: &Inode,
        mode: u16, mask: u16, file_type: u16) -> (u32, u32, u16)
    {
        let mode = vfs::inode::prepare_create_mode(ctx.idmap, parent, mode, mask, file_type, ctx.cred, 0);
        if self.behaviour().grpid {
            (ctx.fsuid(), parent.gid().unwrap_or(0), mode)
        } else {
            vfs::inode::inode_init_owner_idmap(ctx.idmap, parent, mode, ctx.cred)
        }
    }
}
